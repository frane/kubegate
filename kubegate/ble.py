"""Local BLE transport for a KUBE gate (bleak + bleak-retry-connector)."""
from __future__ import annotations

import asyncio
import logging
from typing import Callable

from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.exc import BleakError
from bleak_retry_connector import BleakClientWithServiceCache, establish_connection

from . import const
from .crypto import SessionKeys
from .protocol import action_frame, cpar_frame, info_frame, init_frame, iter_frames

_LOGGER = logging.getLogger(__name__)
_NAME_HINTS = ("KUBE", "AVO", "LEVADA", "EASY")
_CHUNK = 16  # the module expects command writes in 16-byte intervals


class KubeProtocolError(BleakError):
    """The gate returned handshake data of an unexpected shape."""


class KubeAuthError(BleakError):
    """The gate rejected the authentication token."""


async def discover(timeout: float = 8.0) -> list[BLEDevice]:
    """Return BLE devices that look like a KUBE gate module."""
    found: list[BLEDevice] = []
    devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
    for dev, adv in devices.values():
        uuids = [u.lower() for u in (adv.service_uuids or [])]
        name = (dev.name or "").upper()
        if any(const.UUID_SUFFIX in u for u in uuids) or any(h in name for h in _NAME_HINTS):
            found.append(dev)
    return found


def _shape(data) -> str:
    if data is None:
        return "absent"
    if isinstance(data, Exception):
        return f"read failed: {type(data).__name__}"
    printable = all(32 <= b < 127 for b in data)
    return f"{len(data)} bytes{', printable' if data and printable else ''}"


async def probe(target: BLEDevice | str, timeout: float = 20.0) -> dict:
    """Read-only look at a module: its GATT layout and model string.

    Writes nothing and subscribes to nothing, so it is safe on a module variant
    this library does not know. Never raises; problems are reported in the
    result. Identifying values (serial, nonce) are reported by shape only.
    """
    report: dict = {"connected": False}
    client = None
    try:
        dev = target if isinstance(target, BLEDevice) else \
            await BleakScanner.find_device_by_address(str(target), timeout=15.0)
        if dev is None:
            report["error"] = "device not found"
            return report
        client = await asyncio.wait_for(
            establish_connection(BleakClientWithServiceCache, dev, dev.name or dev.address,
                                 max_attempts=2), timeout)
        report["connected"] = True
        chars = {ch.uuid.lower(): ch for svc in client.services for ch in svc.characteristics}
        report["services"] = {svc.uuid: {ch.uuid: sorted(ch.properties) for ch in svc.characteristics}
                              for svc in client.services}
        report["kube_profile"] = all(u in chars for u in (
            const.CHAR_STATUS, const.CHAR_COMMAND, const.CHAR_NONCE, const.CHAR_SERIAL, const.CHAR_TOKEN))

        async def read(uuid: str):
            if uuid not in chars:
                return None
            try:
                return bytes(await asyncio.wait_for(client.read_gatt_char(uuid), 8.0))
            except Exception as err:  # noqa: BLE001
                return err

        model = await read(const.CHAR_MODEL)
        report["model"] = (model.decode("ascii", "replace").strip("\x00 ")
                           if isinstance(model, bytes) else _shape(model))
        report["serial"] = _shape(await read(const.CHAR_SERIAL))
        report["nonce"] = _shape(await read(const.CHAR_NONCE))
        sec = await read(const.CHAR_SEC)
        report["security_state"] = sec.hex() if isinstance(sec, bytes) else _shape(sec)
    except Exception as err:  # noqa: BLE001
        report["error"] = f"{type(err).__name__}: {err}"[:200]
    finally:
        if client is not None:
            try:
                await client.disconnect()
            except Exception:  # noqa: BLE001
                pass
    return report


class KubeBleDevice:
    """Connect to a KUBE gate over BLE and send encrypted commands.

    `target` may be a bleak BLEDevice (preferred, e.g. from Home Assistant's
    bluetooth stack) or a string address (resolved via a scan).
    """

    def __init__(self, target: BLEDevice | str, passkey: str) -> None:
        self._target = target
        self.passkey = passkey
        self._client: BleakClientWithServiceCache | None = None
        self._keys: SessionKeys | None = None
        self._rx = bytearray()
        self._status: dict[str, dict] = {}
        self._listeners: list[Callable[[str, dict], None]] = []
        self.auth_ok: bool | None = None

    @property
    def _name(self) -> str:
        t = self._target
        return getattr(t, "name", None) or getattr(t, "address", None) or str(t)

    @property
    def is_connected(self) -> bool:
        return self._client is not None and self._client.is_connected

    async def _resolve_device(self) -> BLEDevice:
        if isinstance(self._target, BLEDevice):
            return self._target
        dev = await BleakScanner.find_device_by_address(str(self._target), timeout=15.0)
        if dev is None:
            raise BleakError(f"KUBE gate {self._target} not found")
        return dev

    # ---- lifecycle ----
    async def connect(self) -> None:
        device = await self._resolve_device()
        self._client = await establish_connection(
            BleakClientWithServiceCache,
            device,
            self._name,
            disconnected_callback=self._on_disconnect,
        )
        await self._handshake()

    def _on_disconnect(self, _client) -> None:
        _LOGGER.debug("KUBE %s disconnected", self._name)
        self._keys = None

    async def disconnect(self) -> None:
        if self._client and self._client.is_connected:
            try:
                await self._client.stop_notify(const.CHAR_STATUS)
            except Exception:  # noqa: BLE001
                pass
            await self._client.disconnect()
        self._client = None
        self._keys = None

    async def _handshake(self) -> None:
        # Order matches the reference implementation: read serial, subscribe to
        # status notifications BEFORE auth, read the fresh nonce, derive keys,
        # write the auth token, then confirm the security state.
        # Nothing is written unless serial and nonce have the expected shape:
        # the token characteristic holds exactly 16 bytes.
        cli = self._client
        assert cli is not None
        raw_serial = bytes(await cli.read_gatt_char(const.CHAR_SERIAL))
        if len(raw_serial) != 16 or not raw_serial.isascii() or not raw_serial.decode("ascii").isprintable():
            raise KubeProtocolError(
                f"unexpected serial from the gate ({len(raw_serial)} bytes); not authenticating"
            )
        serial = raw_serial.decode("ascii")
        self._rx.clear()
        await cli.start_notify(const.CHAR_STATUS, self._on_notify)
        nonce = bytes(await cli.read_gatt_char(const.CHAR_NONCE))
        if len(nonce) != 16:
            raise KubeProtocolError(
                f"unexpected nonce from the gate ({len(nonce)} bytes); not authenticating"
            )
        self._keys = SessionKeys(self.passkey, serial, nonce)
        if len(self._keys.token) != 16:
            raise KubeProtocolError("derived auth token is not 16 bytes; not writing it")
        await cli.write_gatt_char(const.CHAR_TOKEN, self._keys.token, response=False)
        await asyncio.sleep(0.5)
        try:
            sec = bytes(await cli.read_gatt_char(const.CHAR_SEC))
            self.auth_ok = bool(sec and sec[0] == 1)
        except Exception:  # noqa: BLE001
            self.auth_ok = None
        _LOGGER.debug("KUBE %s handshake: auth_ok=%s", self._name, self.auth_ok)
        if self.auth_ok is False:
            raise KubeAuthError("KUBE gate rejected the BLE authentication (wrong passkey?)")

    # ---- io ----
    async def _write(self, frame: bytes) -> None:
        """Encrypt and write a frame in 16-byte chunks (module requirement)."""
        if not self._client or not self._keys:
            raise BleakError("not connected")
        enc = self._keys.encrypt(frame)
        for i in range(0, len(enc), _CHUNK):
            await self._client.write_gatt_char(
                const.CHAR_COMMAND, enc[i:i + _CHUNK], response=False
            )
            if i + _CHUNK < len(enc):
                await asyncio.sleep(0.04)

    def _on_notify(self, _handle, data: bytearray) -> None:
        if not self._keys:
            return
        self._rx.extend(self._keys.decrypt(bytes(data)))
        frames, leftover = iter_frames(bytes(self._rx))
        self._rx[:] = leftover
        for name, payload in frames:
            _LOGGER.debug("KUBE %s rx: %s=%r", self._name, name, payload)
            if isinstance(payload, dict):
                if name == "cpar":
                    self._status.setdefault("cpar", {}).update(payload)
                else:
                    self._status[name] = payload
            for cb in self._listeners:
                cb(name, payload if isinstance(payload, dict) else {})

    # ---- public api ----
    def add_listener(self, cb: Callable[[str, dict], None]) -> None:
        self._listeners.append(cb)

    async def action(self, name: str) -> None:
        """Send a gate action: open / close / toggle / pedestrian / light."""
        if name not in const.ACTIONS:
            raise ValueError(f"unknown action {name!r}; use {list(const.ACTIONS)}")
        await self._write(action_frame(const.ACTIONS[name]))

    async def refresh(self) -> dict[str, dict]:
        """Read gate status via `cpar` parameter queries (matches the KUBE app).

        c77.1 -> door status (low byte), c76 -> lights/inputs (bit 25 = light on),
        c6A -> total cycles, c6B -> cycles to maintenance. Replies arrive as
        cpar={"<key>":<int>} notifications, merged under status["cpar"].
        """
        self._status.pop("cpar", None)
        await self._write(init_frame())     # kbinf
        await asyncio.sleep(0.2)
        await self._write(info_frame())     # cinf
        await asyncio.sleep(0.4)
        for par in const.STATUS_PARAMS:     # c6A, c6B, c76, c77.1
            await self._write(cpar_frame(par))
            await asyncio.sleep(0.4)
        # the replies trickle in via notify; wait until the key ones land
        for _ in range(30):                 # up to ~3s
            cpar = self._status.get("cpar") or {}
            if "cinf" in self._status and "c77" in cpar:
                break
            await asyncio.sleep(0.1)
        _LOGGER.debug("KUBE %s refresh: frames=%s cpar=%s",
                      self._name, list(self._status), self._status.get("cpar") or {})
        return dict(self._status)

    @property
    def status(self) -> dict[str, dict]:
        return dict(self._status)

    async def __aenter__(self) -> "KubeBleDevice":
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.disconnect()
