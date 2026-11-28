"""Local BLE transport for a KUBE gate (bleak)."""
from __future__ import annotations

import asyncio
import logging
from typing import Callable

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice

from . import const
from .crypto import SessionKeys
from .protocol import action_frame, info_frame, init_frame, iter_frames

_LOGGER = logging.getLogger(__name__)
_NAME_HINTS = ("KUBE", "AVO", "LEVADA", "EASY")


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


class KubeBleDevice:
    """Connect to a KUBE gate over BLE and send encrypted commands."""

    def __init__(self, address: str, passkey: str) -> None:
        self.address = address
        self.passkey = passkey
        self._client: BleakClient | None = None
        self._keys: SessionKeys | None = None
        self._rx = bytearray()
        self._status: dict[str, dict] = {}
        self._listeners: list[Callable[[str, dict], None]] = []

    # ---- lifecycle ----
    async def connect(self) -> None:
        self._client = BleakClient(self.address)
        await self._client.connect()
        await self._handshake()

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
        cli = self._client
        assert cli is not None
        serial_raw = await cli.read_gatt_char(const.CHAR_SERIAL)
        serial = serial_raw.decode("latin1")
        nonce = bytes(await cli.read_gatt_char(const.CHAR_NONCE))
        self._keys = SessionKeys(self.passkey, serial, nonce)
        await cli.write_gatt_char(const.CHAR_TOKEN, self._keys.token, response=False)
        await cli.start_notify(const.CHAR_STATUS, self._on_notify)
        # init + info (mirrors the app's startup)
        await self._write(init_frame())
        await asyncio.sleep(0.3)
        await self._write(info_frame())
        await asyncio.sleep(0.4)

    # ---- io ----
    async def _write(self, frame: bytes) -> None:
        assert self._client and self._keys
        await self._client.write_gatt_char(
            const.CHAR_COMMAND, self._keys.encrypt(frame), response=False
        )

    def _on_notify(self, _handle, data: bytearray) -> None:
        assert self._keys
        self._rx.extend(self._keys.decrypt(bytes(data)))
        frames, self._rx[:] = iter_frames(bytes(self._rx))
        for name, payload in frames:
            if isinstance(payload, dict):
                self._status[name] = payload
            for cb in self._listeners:
                cb(name, payload if isinstance(payload, dict) else {})

    # ---- public api ----
    def add_listener(self, cb: Callable[[str, dict], None]) -> None:
        self._listeners.append(cb)

    async def action(self, name: str) -> None:
        """Send a gate action: open / close / pedestrian / light."""
        if name not in const.ACTIONS:
            raise ValueError(f"unknown action {name!r}; use {list(const.ACTIONS)}")
        await self._write(action_frame(const.ACTIONS[name]))

    async def refresh(self) -> dict[str, dict]:
        await self._write(info_frame())
        await asyncio.sleep(0.5)
        return dict(self._status)

    @property
    def status(self) -> dict[str, dict]:
        return dict(self._status)

    async def __aenter__(self) -> "KubeBleDevice":
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.disconnect()
