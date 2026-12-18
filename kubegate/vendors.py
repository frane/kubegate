"""KUBE vendor registry.

The same Key Automation "KUBE" gate module is sold under several brands. Most
users only know their brand name (AVO, Easy, Key Automation, Levada) and not that
it is a KUBE device underneath. Control is local BLE only; the brand just sets the
user-facing name.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Vendor:
    key: str   # internal flavor id
    name: str  # user-facing brand name


VENDORS: dict[str, Vendor] = {
    "avo": Vendor(key="avo", name="AVO"),
    "easy": Vendor(key="easy", name="Easy"),
    "key": Vendor(key="key", name="Key Automation"),
    "levada": Vendor(key="levada", name="Levada"),
}

DEFAULT_VENDOR = "avo"


def get_vendor(key: str) -> Vendor:
    return VENDORS[key.lower()]
