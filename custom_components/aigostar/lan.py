"""ALCS opt=1 for AiGo Wi-Fi, with explicit LAN/cloud failover.

Wire format follows Alibaba LinkKit ALCS: the last AES block restarts CBC.
Credentials are supplied privately, never logged by this module.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import struct
import threading
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

IV = b"a1b1c1d1e1f1g1h1"
PROPERTIES = ["LightSwitch", "Brightness", "ColorTemperature", "LightMode", "HSVColor"]


class LanError(RuntimeError):
    """Only locally defined, non-sensitive error codes belong in this exception."""


def _option_field(value):
    if 0 <= value < 13:
        return value, b""
    if value < 269:
        return 13, bytes([value - 13])
    if value < 65805:
        return 14, struct.pack("!H", value - 269)
    raise LanError("invalid_coap_option")


def encode_coap(code, mid, token, options, payload=b"", message_type=0):
    if len(token) > 8:
        raise LanError("invalid_coap_token")
    packet = bytes([(1 << 6) | (message_type << 4) | len(token), code]) + struct.pack("!H", mid) + token
    previous = 0
    for number, value in options:
        if number < previous:
            raise LanError("invalid_coap_order")
        delta, de = _option_field(number - previous)
        length, le = _option_field(len(value))
        packet += bytes([(delta << 4) | length]) + de + le + value
        previous = number
    return packet + (b"\xff" + payload if payload else b"")


def decode_coap(packet):
    if len(packet) < 4 or packet[0] >> 6 != 1 or packet[0] & 15 > 8:
        raise LanError("invalid_coap_header")
    typ, code, mid = (packet[0] >> 4) & 3, packet[1], int.from_bytes(packet[2:4], "big")
    end_token = 4 + (packet[0] & 15)
    if end_token > len(packet):
        raise LanError("invalid_coap_token")
    token, offset, number, options = packet[4:end_token], end_token, 0, {}

    def field(nibble, pos):
        if nibble < 13:
            return nibble, pos
        size = {13: 1, 14: 2}.get(nibble)
        if size is None or pos + size > len(packet):
            raise LanError("invalid_coap_option")
        return int.from_bytes(packet[pos:pos + size], "big") + (13 if size == 1 else 269), pos + size

    while offset < len(packet) and packet[offset] != 255:
        first = packet[offset]
        offset += 1
        delta, offset = field(first >> 4, offset)
        size, offset = field(first & 15, offset)
        number += delta
        if offset + size > len(packet):
            raise LanError("invalid_coap_length")
        options.setdefault(number, []).append(packet[offset:offset + size])
        offset += size
    payload = packet[offset + 1:] if offset < len(packet) else b""
    if offset < len(packet) and not payload:
        raise LanError("invalid_coap_payload")
    return typ, code, mid, token, options, payload


def _cbc(key, data, encrypting):
    cipher = Cipher(algorithms.AES(key), modes.CBC(IV))
    worker = cipher.encryptor() if encrypting else cipher.decryptor()
    return worker.update(data) + worker.finalize()


def encrypt(key, raw):
    padding = 16 - len(raw) % 16
    raw += bytes([padding]) * padding
    return _cbc(key, raw[:-16], True) + _cbc(key, raw[-16:], True)


def decrypt(key, raw):
    if not raw or len(raw) % 16:
        raise LanError("invalid_cipher_length")
    plain = _cbc(key, raw[:-16], False) + _cbc(key, raw[-16:], False)
    padding = plain[-1]
    if not 1 <= padding <= 16 or plain[-padding:] != bytes([padding]) * padding:
        raise LanError("invalid_padding")
    return plain[:-padding]


def validate_set(items):
    if not isinstance(items, dict) or not items or set(items) - set(PROPERTIES):
        raise LanError("nonabsolute_command")
    limits = {"LightSwitch": (0, 1), "Brightness": (1, 100), "ColorTemperature": (0, 100), "LightMode": (0, 1)}
    for name, value in items.items():
        if name == "HSVColor":
            if not isinstance(value, dict) or set(value) != {"Hue", "Saturation", "Value"}:
                raise LanError("invalid_color")
            if any(type(value[k]) is not int or not 0 <= value[k] <= top for k, top in (("Hue", 360), ("Saturation", 100), ("Value", 100))):
                raise LanError("invalid_color")
        elif type(value) is not int or not limits[name][0] <= value <= limits[name][1]:
            raise LanError("invalid_property")


def load_config(path):
    path = Path(path)
    if not path.exists():
        return {}
    try:
        devices = json.loads(path.read_text(encoding="utf-8"))["devices"]
        if not isinstance(devices, dict):
            raise ValueError()
        for iot_id, cfg in devices.items():
            for field in ("product_key", "device_name", "access_key", "access_token", "tracker_entity_id", "mac"):
                if not isinstance(cfg[field], str) or not cfg[field]:
                    raise ValueError()
            if cfg["device"]["iotId"] != iot_id or cfg["device"].get("netType") != "NET_WIFI":
                raise ValueError()
            if cfg["device"].get("productKey") != cfg["product_key"] or cfg["device"].get("deviceName") != cfg["device_name"]:
                raise ValueError()
            if cfg["mac"].lower().replace(":", "") != cfg["device_name"].lower():
                raise ValueError()
            if not cfg["device_name"].isalnum() or not cfg["product_key"].isalnum():
                raise ValueError()
        return devices
    except (KeyError, TypeError, ValueError, OSError):
        raise LanError("invalid_lan_configuration") from None


def tracker_host(state, expected_mac):
    if state is None or state.state != "home" or str(state.attributes.get("mac", "")).lower() != expected_mac.lower():
        raise LanError("tracker_unavailable")
    try:
        address = ipaddress.IPv4Address(state.attributes.get("ip", ""))
    except (ValueError, TypeError):
        raise LanError("invalid_tracker_ip") from None
    if not address.is_private or address.is_loopback or address.is_unspecified or address.is_multicast:
        raise LanError("invalid_tracker_ip")
    return str(address)


class AlcsClient:
    def __init__(self, config, resolve_host):
        self.config = config
        self.resolve_host = resolve_host
        self._lock = threading.RLock()
        self._socket = None
        self._host = None
        self._key = None
        self._session = None
        self._expires = 0
        self._sequence = secrets.randbelow(1_000_000)

    def close(self):
        with self._lock:
            if self._socket:
                self._socket.close()
            self._socket = self._key = self._session = self._host = None
            self._expires = 0

    def _json(self, method, params):
        self._sequence += 1
        return {"id": str(self._sequence), "version": "1.0", "method": method, "params": params}

    def _exchange(self, method, path, payload, content_format, session=None):
        mid, token = secrets.randbelow(65536), secrets.token_bytes(4)
        options = [(11, part.encode()) for part in path.strip("/").split("/")]
        options.append((12, bytes([content_format])))
        if session is not None:
            options.append((71, session.to_bytes(max(1, (session.bit_length() + 7) // 8), "big")))
        deadline = time.monotonic() + 3
        self._socket.send(encode_coap(method, mid, token, options, payload))
        while time.monotonic() < deadline:
            self._socket.settimeout(max(.01, deadline - time.monotonic()))
            typ, code, rid, returned_token, opts, body = decode_coap(self._socket.recv(32768))
            if typ == 3:
                if rid == mid:
                    raise LanError("coap_reset")
                continue
            if typ == 2 and code == 0 and rid == mid:
                continue
            if returned_token != token or (typ == 2 and rid != mid):
                continue
            if typ == 0:
                self._socket.send(encode_coap(0, rid, b"", [], message_type=2))
            if not 64 <= code < 96:
                raise LanError("coap_rejected")
            return opts, body
        raise LanError("coap_timeout")

    def _authenticate(self):
        try:
            host = str(ipaddress.IPv4Address(self.resolve_host()))
            address = ipaddress.IPv4Address(host)
            if not address.is_private or address.is_loopback or address.is_unspecified or address.is_multicast:
                raise ValueError()
        except (ValueError, TypeError):
            raise LanError("invalid_host") from None
        if host != self._host or self._socket is None:
            self.close()
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._socket.connect((host, 5683))  # Connected UDP also rejects packets from other peers.
            self._host = host
        if self._key is not None and time.monotonic() < self._expires:
            return
        cfg = self.config
        nonce = secrets.token_hex(8)
        access_token = cfg["access_token"].encode()
        auth = self._json("core/service/auth", {
            "prodKey": cfg["product_key"], "deviceName": cfg["device_name"],
            "encrypt": "payload", "randomKey": nonce, "accessKey": cfg["access_key"],
            "sign": base64.b64encode(hmac.new(access_token, nonce.encode(), hashlib.sha1).digest()).decode(),
        })
        path = f'/dev/{cfg["product_key"]}/{cfg["device_name"]}/core/service/auth'
        _, raw = self._exchange(1, path, json.dumps(auth, separators=(",", ":")).encode(), 50)
        response = json.loads(raw)
        if not isinstance(response, dict) or response.get("code") != 200 or str(response.get("id")) != auth["id"]:
            raise LanError("authentication_rejected")
        data = response.get("data", {})
        if not isinstance(data, dict):
            raise LanError("invalid_authentication_data")
        server_nonce = data.get("randomKey")
        if not isinstance(server_nonce, str) or len(server_nonce) != 15 or data.get("opt") != 1:
            raise LanError("unsupported_session")
        expected = base64.b64encode(hmac.new(access_token, (server_nonce + "\0").encode(), hashlib.sha1).digest()).decode()
        if not isinstance(data.get("sign"), str) or not hmac.compare_digest(expected, data["sign"]):
            raise LanError("invalid_server_signature")
        session = data.get("sessionId")
        if type(session) is not int or not 0 < session <= 0xffffffff:
            raise LanError("invalid_session")
        self._session = session
        self._key = hmac.new(access_token, (nonce + server_nonce).encode(), hashlib.sha1).digest()[:16]
        self._expires = time.monotonic() + 60  # Renew before the SDK's 120s server expiry.

    def _request(self, operation, params):
        with self._lock:
            try:
                self._authenticate()
                request = self._json("thing.service.property." + operation, params)
                cfg = self.config
                path = f'/sys/{cfg["product_key"]}/{cfg["device_name"]}/thing/service/property/{operation}'
                opts, body = self._exchange(1 if operation == "get" else 2, path,
                    encrypt(self._key, json.dumps(request, separators=(",", ":")).encode()), 42, self._session)
                if len(opts.get(71, [])) != 1 or int.from_bytes(opts[71][0], "big") != self._session:
                    raise LanError("response_session_mismatch")
                # TG7100C labels even encrypted replies text/plain (format0).
                if 12 in opts and opts[12] not in ([b""], [b"\x2a"]):
                    raise LanError("response_format_mismatch")
                response = json.loads(decrypt(self._key, body))
                if not isinstance(response, dict) or response.get("code") != 200 or str(response.get("id")) != request["id"]:
                    raise LanError("property_request_rejected")
                result = response.get("data", {})
                if not isinstance(result, dict):
                    raise LanError("invalid_properties")
                if operation == "get" and result.get("LightSwitch") not in (0, 1):
                    raise LanError("missing_switch_state")
                return result
            except (LanError, OSError, ValueError, TypeError, KeyError):
                self.close()
                raise

    def get_properties_sync(self):
        return self._request("get", PROPERTIES)

    def set_properties_sync(self, items):
        validate_set(items)
        self._request("set", items)


class LanFirstClient:
    def __init__(self, local, cloud, on_change=None):
        self.local, self.cloud = local, cloud
        self.transport = "unknown"
        self.last_error = None
        self.changed_at = None
        self._on_change = on_change
        self._lock = threading.RLock()

    @property
    def iot_token(self):
        return self.cloud.iot_token

    @iot_token.setter
    def iot_token(self, value):
        self.cloud.iot_token = value

    def _mark(self, transport, error=None):
        changed = self.transport != transport
        self.transport, self.last_error = transport, error
        if changed:
            self.changed_at = datetime.now(timezone.utc).isoformat()
            if self._on_change:
                self._on_change(transport, error)

    def _call(self, method, *args):
        with self._lock:
            try:
                result = getattr(self.local, method)(*args)
            except (LanError, OSError, ValueError, TypeError, KeyError) as exc:
                reason = type(exc).__name__  # No exception text: it may contain private payloads.
                try:
                    result = getattr(self.cloud, method)(*args)
                except Exception:
                    self._mark("unavailable", reason)
                    raise LanError("lan_and_cloud_unavailable") from None
                self._mark("cloud_fallback", reason)
                return result
            self._mark("lan")
            return result

    def get_properties_sync(self):
        return self._call("get_properties_sync")

    def set_properties_sync(self, items):
        validate_set(items)
        self._call("set_properties_sync", items)

    def close(self):
        with self._lock:
            self.local.close()
