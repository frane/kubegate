"""kubegate — control Key Automation KUBE gate modules (AVO, Easy, Key Automation, Levada).

Local BLE control is fully supported. Cloud (remote) control and account-based
discovery are provided by the `cloud` module.
"""
from __future__ import annotations

from .const import ACTIONS
from .crypto import SessionKeys, decode_passkey, encrypt_data, xor
from .protocol import action_frame, build_frame, cpar_frame, info_frame, init_frame, iter_frames
from .vendors import VENDORS, DEFAULT_VENDOR, Vendor, get_vendor

__all__ = [
    "ACTIONS",
    "SessionKeys", "decode_passkey", "encrypt_data", "xor",
    "action_frame", "build_frame", "cpar_frame", "info_frame", "init_frame", "iter_frames",
    "VENDORS", "DEFAULT_VENDOR", "Vendor", "get_vendor",
]

__version__ = "0.1.6"
