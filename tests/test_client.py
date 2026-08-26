"""Tests for EufyLifeBLEDevice connection handling."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from eufylife_ble_client.client import EufyLifeBLEDevice


class _FakeServices:
    """A services collection that never resolves any characteristic."""

    def get_characteristic(self, _uuid):
        return None


def _make_fake_client(*, has_get_services: bool) -> MagicMock:
    client = MagicMock()
    client.services = _FakeServices()
    client.is_connected = True
    client.start_notify = AsyncMock()
    if has_get_services:
        client.get_services = AsyncMock(return_value=_FakeServices())
    else:
        del client.get_services
    return client


@pytest.mark.asyncio
async def test_ensure_connected_skips_missing_get_services_fallback():
    """Connecting must not crash when the BleakClient has no get_services.

    Home Assistant's Bluetooth integration wraps connections in
    HaBleakClientWithServiceCache, which does not implement the legacy
    get_services() method. Calling it unconditionally raises AttributeError
    and aborts the connection every time client.services comes back empty
    on the first attempt.
    """
    device = EufyLifeBLEDevice("eufy T9120")
    device._ble_device = MagicMock()

    fake_client = _make_fake_client(has_get_services=False)

    with patch(
        "eufylife_ble_client.client.establish_connection",
        AsyncMock(return_value=fake_client),
    ):
        await device._ensure_connected()

    assert device._client is fake_client
    fake_client.start_notify.assert_awaited_once()


@pytest.mark.asyncio
async def test_ensure_connected_still_uses_get_services_fallback_when_available():
    """BleakClient implementations that do expose get_services should still use it."""
    device = EufyLifeBLEDevice("eufy T9120")
    device._ble_device = MagicMock()

    fake_client = _make_fake_client(has_get_services=True)

    with patch(
        "eufylife_ble_client.client.establish_connection",
        AsyncMock(return_value=fake_client),
    ):
        await device._ensure_connected()

    fake_client.get_services.assert_awaited_once()