"""Offline tests for the optional AiGo LAN transport."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tests.ha_stubs import install_ha_stubs

install_ha_stubs()

from custom_components.aigostar.lan import LanError, LanFirstClient, load_config
from custom_components.aigostar.coordinator import AigostarCoordinator
from custom_components.aigostar import async_setup_entry
from custom_components.aigostar.const import CONF_EMAIL, CONF_PASSWORD, DOMAIN
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from tests.fake_cloud import FakeCloud


class _LocalFailure:
    def get_properties_sync(self):
        raise LanError("offline")

    def set_properties_sync(self, _items):
        raise LanError("offline")

    def close(self):
        pass


class _Cloud:
    iot_token = "token"

    def get_properties_sync(self):
        return {"LightSwitch": 1}

    def set_properties_sync(self, items):
        self.items = items


class _CachedLanClient:
    def __init__(self) -> None:
        self.commands: list[dict] = []

    def get_properties_sync(self):
        return {"LightSwitch": 1, "Brightness": 40, "ColorTemperature": 30}

    def set_properties_sync(self, items):
        self.commands.append(dict(items))


def _cached_lan_config() -> dict:
    return {
        "devices": {
            "cached-bulb": {
                "product_key": "product",
                "device_name": "aabbccddeeff",
                "access_key": "test-key",
                "access_token": "test-token",
                "tracker_entity_id": "device_tracker.cached_bulb",
                "mac": "aa:bb:cc:dd:ee:ff",
                "device": {
                    "iotId": "cached-bulb",
                    "productKey": "product",
                    "deviceName": "aabbccddeeff",
                    "netType": "NET_WIFI",
                    "nickName": "Cached bulb",
                },
            }
        }
    }


class TestLanTransport(unittest.IsolatedAsyncioTestCase):
    def test_missing_configuration_is_optional(self) -> None:
        self.assertEqual(load_config(Path("does-not-exist.json")), {})

    def test_invalid_configuration_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aigostar_lan.json"
            path.write_text(json.dumps({"devices": {"x": {}}}), encoding="utf-8")
            with self.assertRaises(LanError):
                load_config(path)

    def test_existing_lan_schema_keeps_cached_device(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aigostar_lan.json"
            path.write_text(
                json.dumps(_cached_lan_config()),
                encoding="utf-8",
            )
            config = load_config(path)
        self.assertEqual(config["cached-bulb"]["device"]["nickName"], "Cached bulb")

    def test_lan_failure_falls_back_to_cloud(self) -> None:
        cloud = _Cloud()
        client = LanFirstClient(_LocalFailure(), cloud)
        self.assertEqual(client.get_properties_sync(), {"LightSwitch": 1})
        self.assertEqual(client.transport, "cloud_fallback")
        client.set_properties_sync({"LightSwitch": 1})
        self.assertEqual(cloud.items, {"LightSwitch": 1})

    async def test_failed_lan_does_not_read_an_offline_cloud_shadow(self) -> None:
        coordinator = AigostarCoordinator(
            HomeAssistant(), ConfigEntry(entry_id="offline-device"),
            email="offline@example.com", password="unused", app_key="key",
            app_secret="secret", session={"iotToken": "mock"},
        )
        coordinator._lan_clients = {"bulb": _LocalFailure()}
        with patch.object(coordinator, "_async_call_with_auth_retry") as cloud:
            result = await coordinator._async_fetch_online_properties(
                asyncio.Semaphore(1), "bulb", {"LightSwitch": 0}, False
            )
            cloud.assert_not_awaited()
        self.assertEqual(result, ("bulb", False, {"LightSwitch": 0}))
        coordinator.close_lan_clients()
        self.assertFalse(coordinator._lan_clients)

    async def test_cached_lan_device_starts_without_cloud_session(self) -> None:
        hass = HomeAssistant()
        coordinator = AigostarCoordinator(
            hass,
            ConfigEntry(entry_id="cached-lan"),
            email="offline@example.com",
            password="unused",
            app_key="key",
            app_secret="secret",
            session={},
        )
        local = _CachedLanClient()
        coordinator._lan_clients = {"cached-bulb": local}
        coordinator._lan_devices = {
            "cached-bulb": {
                "iotId": "cached-bulb",
                "deviceName": "cachedbulb",
                "productKey": "product",
                "netType": "NET_WIFI",
                "nickName": "Cached bulb",
            }
        }

        await coordinator.async_config_entry_first_refresh()

        self.assertTrue(coordinator.data["cached-bulb"].online)
        self.assertEqual(coordinator.data["cached-bulb"].properties["LightSwitch"], 1)
        self.assertTrue(
            await coordinator.async_set_device_properties("cached-bulb", {"LightSwitch": 0})
        )
        self.assertEqual(local.commands, [{"LightSwitch": 0}])

    async def test_setup_falls_back_to_cached_lan_when_login_fails(self) -> None:
        class _Config:
            def __init__(self, path: Path) -> None:
                self._path = path

            def path(self, name: str) -> str:
                return str(self._path / name)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "aigostar_lan.json").write_text(
                json.dumps(_cached_lan_config()), encoding="utf-8"
            )
            hass = HomeAssistant()
            hass.config = _Config(path)
            hass.states = type("States", (), {"get": staticmethod(lambda _entity: None)})()
            entry = ConfigEntry(
                entry_id="cached-lan",
                data={CONF_EMAIL: "offline@example.com", CONF_PASSWORD: "unused"},
            )
            local = _CachedLanClient()
            cloud = FakeCloud([], {})
            cloud.login_error = RuntimeError("offline")
            with cloud, patch("custom_components.aigostar.coordinator.AlcsClient", return_value=local):
                self.assertTrue(await async_setup_entry(hass, entry))

        self.assertTrue(hass.data[DOMAIN][entry.entry_id].data["cached-bulb"].online)

