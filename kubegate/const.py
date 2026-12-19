"""Constants for the KUBE gate protocol (Key Automation KUBE module)."""
from __future__ import annotations

# GATT service / characteristics (UUID suffix is shared by the whole service)
UUID_SUFFIX = "-0190-4567-8fab-4d4158a4eeaf"


def _c(short: str) -> str:
    return f"{short}{UUID_SUFFIX}"


CHAR_STATUS = _c("f1110021")   # read + notify: encrypted status frames
CHAR_COMMAND = _c("f1110022")  # write-without-response: encrypted command frames
CHAR_MODEL = _c("f1110023")    # read: model string, e.g. "KUBEWF"

# Standard GATT Device Information service (read-only, not secret) -- logged
# during provisioning so a failed setup report identifies the exact variant.
CHAR_DI_MODEL = "00002a24-0000-1000-8000-00805f9b34fb"      # model number string
CHAR_DI_FIRMWARE = "00002a26-0000-1000-8000-00805f9b34fb"   # firmware revision
CHAR_DI_HARDWARE = "00002a27-0000-1000-8000-00805f9b34fb"   # hardware revision
CHAR_DI_MANUFACTURER = "00002a29-0000-1000-8000-00805f9b34fb"
CHAR_NONCE = _c("f1170002")    # read: per-connection 16-byte nonce
CHAR_SERIAL = _c("f1170003")   # read: serial/mac ascii, e.g. "0000AABBCCDDEEFF"
CHAR_TOKEN = _c("f1170005")    # write: auth token (handshake)
CHAR_SEC = _c("f1170006")     # read: security/auth state (1 = authenticated)
CHAR_MASTERKEY = _c("f1170007")  # write: master key (enrollment root)
CHAR_PASSKEY = _c("f1170004")    # write: passkey (XOR'd with enckey0 on an UNSET module)

# Enrollment sentinel: a module with this passkey is unprovisioned (plaintext channel).
SENTINEL_UNSET_PASSKEY = "DEADBEEFDEADBEEF"

# Gate action values (central command "C30B"), matching the app's "com" bitmask.
CMD_OPEN = 1          # ONLY_OPEN (deterministic open; preferred for a cover)
CMD_CLOSE = 4         # ONLY_CLOSE
CMD_TOGGLE = 8        # OPEN_CLOSE_TOGGLE
CMD_PEDESTRIAN = 128  # OPEN_SLIGHTLY_OR_CLOSE (pedestrian / single leaf)
CMD_LIGHT = 256       # LIGHTS

ACTIONS = {
    "open": CMD_OPEN,
    "close": CMD_CLOSE,
    "toggle": CMD_TOGGLE,
    "pedestrian": CMD_PEDESTRIAN,
    "light": CMD_LIGHT,
}

CENTRAL_CMD = "C30B"  # action opcode used in {"cmd": CENTRAL_CMD, "val": N}

# Status read: `cpar` parameter queries (response arrives as cpar={"<key>":<int>}).
# Verified against the KUBE app:
#   c77 low byte  -> door status (see states.DOOR_STATUS_LABELS)
#   c76 bit 25    -> courtesy light on/off
#   c6A / c6B     -> total cycles / cycles-to-maintenance
STATUS_PARAMS = ("c6A", "c6B", "c76", "c77.1")

# Frame delimiters
FRAME_START = b"@"
FRAME_END = b"#"
