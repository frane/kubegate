"""Constants for the KUBE gate protocol (Key Automation KUBE module)."""
from __future__ import annotations

# GATT service / characteristics (UUID suffix is shared by the whole service)
UUID_SUFFIX = "-0190-4567-8fab-4d4158a4eeaf"


def _c(short: str) -> str:
    return f"{short}{UUID_SUFFIX}"


CHAR_STATUS = _c("f1110021")   # read + notify: encrypted status frames
CHAR_COMMAND = _c("f1110022")  # write-without-response: encrypted command frames
CHAR_MODEL = _c("f1110023")    # read: model string, e.g. "KUBEWF"
CHAR_NONCE = _c("f1170002")    # read: per-connection 16-byte nonce
CHAR_SERIAL = _c("f1170003")   # read: serial/mac ascii, e.g. "0000AABBCCDDEEFF"
CHAR_TOKEN = _c("f1170005")    # write: auth token (handshake)

# Gate action values (central command "C30B"). Match the app's "com" capability bitmask.
CMD_OPEN = 8        # OPEN_CLOSE_TOGGLE (opens from closed)
CMD_CLOSE = 4
CMD_PEDESTRIAN = 128
CMD_LIGHT = 256

ACTIONS = {
    "open": CMD_OPEN,
    "close": CMD_CLOSE,
    "pedestrian": CMD_PEDESTRIAN,
    "light": CMD_LIGHT,
}

CENTRAL_CMD = "C30B"  # action opcode used in {"cmd": CENTRAL_CMD, "val": N}

# Frame delimiters
FRAME_START = b"@"
FRAME_END = b"#"
