import asyncio

from eufylife_ble_client.client import EufyLifeBLEDevice


T9140_NOTIFY_UUID = "4143f6b2-5300-4900-4700-414943415245"
T9140_WRITE_UUID = "4143f6b1-5300-4900-4700-414943415245"


class FakeServices:
    """T9140 services with weight characteristics but no battery service."""

    def __init__(self):
        self.notify_char = object()
        self.write_char = object()

    def get_characteristic(self, uuid):
        if uuid == T9140_NOTIFY_UUID:
            return self.notify_char

        if uuid == T9140_WRITE_UUID:
            return self.write_char

        return None


class FakeClient:
    def __init__(self):
        self.read_called = False

    async def read_gatt_char(self, characteristic):
        self.read_called = True
        raise AssertionError(
            "Battery characteristic must not be read when it is unavailable"
        )


def test_t9140_without_battery_characteristic():
    async def scenario():
        device = EufyLifeBLEDevice("eufy T9140")
        services = FakeServices()

        resolved = device._resolve_characteristics(services)

        assert resolved is True
        assert device._notify_char is services.notify_char
        assert device._write_char is services.write_char
        assert device._battery_char is None

        client = FakeClient()
        device._client = client

        await device._read_battery_level()

        assert client.read_called is False
        assert device.battery_level is None

    asyncio.run(scenario())
