"""probe() against a fake GATT client: read-only, never raises."""
import asyncio

import kubegate.ble as ble
from kubegate import const


class _Char:
    def __init__(self, uuid, props=("read",)):
        self.uuid, self.properties = uuid, list(props)


class _Service:
    def __init__(self, uuid, chars):
        self.uuid, self.characteristics = uuid, chars


class _Client:
    def __init__(self, values, fail=()):
        self._values, self._fail = values, set(fail)
        self.services = [_Service(const._c("f1110020"), [_Char(u) for u in values])]
        self.reads, self.disconnected, self.other_calls = [], False, []

    async def read_gatt_char(self, uuid):
        self.reads.append(uuid)
        if uuid in self._fail:
            raise RuntimeError("boom")
        return bytearray(self._values[uuid])

    async def disconnect(self):
        self.disconnected = True

    def __getattr__(self, name):  # any write / notify would land here
        self.other_calls.append(name)
        raise AssertionError(f"probe must not call {name}")


def _run(monkeypatch, client):
    async def fake_connect(*a, **kw):
        return client
    monkeypatch.setattr(ble, "establish_connection", fake_connect)
    dev = ble.BLEDevice("AA:BB:CC:DD:EE:FF", "KUBEXX 0011223344", {})
    return asyncio.run(ble.probe(dev))


FULL = {const.CHAR_STATUS: b"", const.CHAR_COMMAND: b"", const.CHAR_MODEL: b"KUBEWF\x00",
        const.CHAR_NONCE: bytes(range(16)), const.CHAR_SERIAL: b"00000011223344FF",
        const.CHAR_TOKEN: b"", const.CHAR_SEC: b"\x00"}


def test_probe_reports_layout_and_model_without_identifiers(monkeypatch):
    client = _Client(FULL)
    report = _run(monkeypatch, client)
    assert report["connected"] and report["kube_profile"] is True
    assert report["model"] == "KUBEWF"
    assert report["serial"] == "16 bytes, printable" and report["nonce"] == "16 bytes"
    assert report["security_state"] == "00"
    assert "0011223344" not in str(report)
    assert set(client.reads) == {const.CHAR_MODEL, const.CHAR_SERIAL, const.CHAR_NONCE, const.CHAR_SEC}
    assert client.disconnected and not client.other_calls


def test_probe_on_a_foreign_layout(monkeypatch):
    report = _run(monkeypatch, _Client({"0000ffe1-0000-1000-8000-00805f9b34fb": b"x"}))
    assert report["connected"] and report["kube_profile"] is False
    assert report["model"] == "absent" and report["serial"] == "absent"


def test_probe_survives_failing_reads_and_failing_connects(monkeypatch):
    report = _run(monkeypatch, _Client(FULL, fail={const.CHAR_MODEL}))
    assert report["model"] == "read failed: RuntimeError" and report["serial"] == "16 bytes, printable"

    async def no_connect(*a, **kw):
        raise TimeoutError("no answer")
    monkeypatch.setattr(ble, "establish_connection", no_connect)
    report = asyncio.run(ble.probe(ble.BLEDevice("AA:BB:CC:DD:EE:FF", "KUBEXX 0011223344", {})))
    assert report["connected"] is False and report["error"].startswith("TimeoutError")
