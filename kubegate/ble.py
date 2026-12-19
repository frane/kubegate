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
from .crypto import SessionKeys, generate_key, master_write, passkey_write, valid_secret_code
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


async def provision(target: BLEDevice | str, secret_code: str, *,
                    passkey: str | None = None, timeout: float = 20.0,
                    verify: bool = True) -> dict:
    """Pair/enroll a KUBE module over pure BLE using the printed secret code.

    Requires physical possession of the module's secret-code card (the 16-char
    code printed on it). Enrolls cleanly on a fresh / factory-reset (UNSET)
    module; on an already-provisioned (SET) module this acts as a take-over. The
    enrollment state is read and logged for tracing either way.

    The secret code on the card IS the master key (verified: the app writes it
    verbatim to f1170007). Sequence, matching the vendor app:
      master key = secret_code            -> f1170007 (plain on UNSET, XOR enckey0 on a SET take-over)
      enckey0    = AES-ECB(secret_code, serial)
      passkey    = XOR(new_passkey, enckey0) -> f1170004
      control then uses enckey1 = AES-ECB(passkey, serial).

    No cloud, no account, no physical reset. Works on any brand. This is a
    TAKE-OVER: like the official app, reusing the secret code removes the prior
    user pairing and shared accesses (radio transmitters are unaffected — they
    live in the control unit, not the KUBE module). HA generates the passkey.

    Returns {ok, passkey, serial, verified, error?, log}. `log` is a redacted,
    step-by-step trace (no secret code, no passkey, no key bytes) emitted to the
    logger too — meant to be copied from the Home Assistant log and sent in for
    support. Keep the returned passkey — it is what the integration uses for all
    later control.
    """
    passkey = passkey or generate_key()
    masterkey = secret_code
    report: dict = {"ok": False, "passkey": passkey, "log": []}

    def step(msg: str) -> None:
        report["log"].append(msg)
        _LOGGER.info("KUBE provision: %s", msg)

    client = None
    step(f"start (secret code = {len(secret_code)} chars, fresh passkey generated)")
    if not valid_secret_code(secret_code):
        report["code_valid"] = False
        report["error"] = ("secret code failed its checksum -- it is likely mistyped or not a valid "
                           "16-char KUBE card code. Nothing was written to the module.")
        step(report["error"])
        return report
    report["code_valid"] = True
    step("secret code checksum OK")
    try:
        dev = target if isinstance(target, BLEDevice) else \
            await BleakScanner.find_device_by_address(str(target), timeout=15.0)
        if dev is None:
            report["error"] = "device not found (out of Bluetooth range, or wrong MAC)"
            _LOGGER.warning("KUBE provision: %s", report["error"])
            return report
        name = getattr(dev, "name", None) or getattr(dev, "address", None) or str(dev)
        step(f"connecting to {name}")
        client = await asyncio.wait_for(
            establish_connection(BleakClientWithServiceCache, dev, name, max_attempts=2), timeout)
        step("connected; reading serial (f1170003)")
        raw_serial = bytes(await client.read_gatt_char(const.CHAR_SERIAL))
        serial = raw_serial.decode("ascii", "ignore")
        report["serial"] = serial
        if len(raw_serial) != 16:
            report["error"] = (f"unexpected serial length ({len(raw_serial)} bytes, expected 16) "
                               "— aborting before writing anything")
            _LOGGER.warning("KUBE provision: %s", report["error"])
            return report
        step(f"serial = {serial}")

        # Identify the exact module variant in the log (read-only; not secret).
        # Different KUBE models (KUBEU/KUBEW/...) can differ in firmware, so a
        # failed setup report should say which one it is.
        def _txt(b: bytes) -> str:
            try:
                return b.decode("ascii", "ignore").strip("\x00").strip()
            except Exception:  # noqa: BLE001
                return b.hex()
        info = {}
        for key, char in (("model", const.CHAR_MODEL), ("model_number", const.CHAR_DI_MODEL),
                          ("firmware", const.CHAR_DI_FIRMWARE), ("hardware", const.CHAR_DI_HARDWARE),
                          ("manufacturer", const.CHAR_DI_MANUFACTURER)):
            try:
                info[key] = _txt(bytes(await client.read_gatt_char(char)))
            except Exception:  # noqa: BLE001
                pass
        report["device_info"] = info
        if info:
            step("device info: " + ", ".join(f"{k}={v}" for k, v in info.items() if v))

        # Trace the enrollment state (for diagnosing a failed provision). Reading
        # f1170007/f1170004 returns a status byte: 0 = UNSET, non-zero = SET.
        # Logged only — provision proceeds in every case.
        try:
            m = bytes(await client.read_gatt_char(const.CHAR_MASTERKEY))
            pk = bytes(await client.read_gatt_char(const.CHAR_PASSKEY))
            report["masterset"] = bool(m and m[0] != 0)
            report["passkeyset"] = bool(pk and pk[0] != 0)
            step(f"state: masterset={'SET' if report['masterset'] else 'UNSET'} [{m.hex() if m else '-'}], "
                 f"passkeyset={'SET' if report['passkeyset'] else 'UNSET'} [{pk.hex() if pk else '-'}]")
            if report["masterset"] or report["passkeyset"]:
                step("note: module reports SET (already provisioned) — this is a take-over; "
                     "a plain master write enrolls cleanly only on an UNSET module")
        except Exception as serr:  # noqa: BLE001
            step(f"could not read enrollment state ({type(serr).__name__})")

        # Master key first. On an UNSET module it is written plain; on a SET
        # module (take-over) it is written XOR(masterkey, enckey0) -- the
        # master-authorised form (vendor app R0/f.java::f0). Writing a plain
        # master to a SET module is wrong and disturbs the pairing.
        masterset = bool(report.get("masterset"))
        mwrite = master_write(masterkey, serial, masterset=masterset)
        step(f"writing master key -> f1170007 ({len(mwrite)} bytes, "
             f"{'XOR enckey0 (take-over)' if masterset else 'plain'}, with response)")
        await client.write_gatt_char(const.CHAR_MASTERKEY, mwrite, response=True)

        # The vendor app sets a new passkey only when the module reports
        # passkeyset=UNSET; on SET it returns error_masterkey. A master-authorised
        # write should drop a SET module back to UNSET, so re-read before writing
        # rather than blindly writing a passkey the module will reject.
        try:
            pk2 = bytes(await client.read_gatt_char(const.CHAR_PASSKEY))
            passkeyset_now = bool(pk2 and pk2[0] != 0)
            step(f"re-reading passkey state after master write: "
                 f"{'SET' if passkeyset_now else 'UNSET'} [{pk2.hex() if pk2 else '-'}]")
        except Exception as rerr:  # noqa: BLE001
            passkeyset_now = False
            step(f"could not re-read passkey state ({type(rerr).__name__}); proceeding")

        if passkeyset_now:
            # Mirrors the app's error_masterkey: the module did not accept the
            # master write as a re-enroll. Do not write a passkey it will reject.
            report["error"] = ("module still reports passkey SET after the master write "
                               "(error_masterkey) -- the secret code is likely wrong for this "
                               "module, or the board needs a factory reset. No passkey written.")
            step(report["error"])
            report["ok"] = False
            return report

        pwrite = passkey_write(passkey, masterkey, serial)
        step(f"writing new passkey -> f1170004 ({len(pwrite)} bytes, with response)")
        # ACKed: a dropped no-response write on a weak adapter leaves the module
        # without the new passkey, so the in-session verify then fails (SEC=0).
        await client.write_gatt_char(const.CHAR_PASSKEY, pwrite, response=True)
        report["written"] = True

        # Data point: did the new passkey actually commit on this module?
        try:
            pk3 = bytes(await client.read_gatt_char(const.CHAR_PASSKEY))
            step("re-reading passkey state after passkey write: "
                 f"{'SET' if (pk3 and pk3[0] != 0) else 'UNSET'} [{pk3.hex() if pk3 else '-'}]")
        except Exception as prr:  # noqa: BLE001
            step(f"could not re-read passkey state after write ({type(prr).__name__})")

        if verify:
            # Verify on the SAME connection as the writes, with the full handshake
            # (subscribe status notify f1110021, then read nonce, write token, read
            # SEC). This mirrors the vendor app's enrollment exactly: a1 runs
            # H0 (the master+passkey writes) then K0 (the handshake) on one
            # connection, no reconnect. Earlier builds only did same-connection +
            # stripped handshake, or reconnect + full handshake -- never the
            # combination the app actually uses.
            frames: list[bytes] = []
            try:
                await client.start_notify(
                    const.CHAR_STATUS, lambda _h, data: frames.append(bytes(data)))
                step("verify: subscribed to status notify (f1110021)")
            except Exception as nerr:  # noqa: BLE001
                step(f"verify: could not subscribe status notify ({type(nerr).__name__})")
            try:
                nonce = bytes(await client.read_gatt_char(const.CHAR_NONCE))
                step(f"verify: nonce={nonce.hex()}, writing auth token (f1170005)")
                keys = SessionKeys(passkey, serial, nonce)
                await client.write_gatt_char(const.CHAR_TOKEN, keys.token, response=True)
                await asyncio.sleep(0.5)
                sec = bytes(await client.read_gatt_char(const.CHAR_SEC))
                report["verified"] = bool(sec and sec[0] == 1)
                step(f"security status byte = {sec.hex() if sec else '(empty)'} "
                     f"-> verified = {report['verified']}")
            except Exception as verr:  # noqa: BLE001
                report["verified"] = None
                step(f"verify handshake inconclusive ({type(verr).__name__}: {verr})"[:160])
            if frames:
                report["verify_notifications"] = [f.hex() for f in frames]
                step(f"module pushed {len(frames)} status notification frame(s) during verify: "
                     + ", ".join(f.hex() for f in frames[:4]))
            else:
                step("module pushed no status notifications during verify")
            report["ok"] = report.get("verified") is True
        else:
            report["ok"] = True
        step(f"finished: ok={report['ok']} verified={report.get('verified')}")
    except Exception as err:  # noqa: BLE001
        report["error"] = f"{type(err).__name__}: {err}"[:200]
        last = report["log"][-1] if report["log"] else "start"
        _LOGGER.error("KUBE provision: FAILED after step '%s': %s", last, report["error"])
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
        self._raw_notifications: list[bytes] = []  # raw frames, for diagnostics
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
        # ACKed write: on a weak/lossy link a write-without-response can be
        # silently dropped, so the module never gets the token and auth "fails".
        await cli.write_gatt_char(const.CHAR_TOKEN, self._keys.token, response=True)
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
            # Write-without-response, matching the vendor app (which fire-and-
            # forgets command chunks, then waits). Write-with-response drops the
            # link on some BLE proxies (e.g. ESPHome), so these are never ACKed.
            await self._client.write_gatt_char(
                const.CHAR_COMMAND, enc[i:i + _CHUNK], response=False
            )
            if i + _CHUNK < len(enc):
                await asyncio.sleep(0.04)

    def _on_notify(self, _handle, data: bytearray) -> None:
        self._raw_notifications.append(bytes(data))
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
