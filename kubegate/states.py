"""KUBE gate status decoding.

The live door status is the low byte of parameter `c77` (read via a `cpar`
query); courtesy-light state is bit 25 of `c76`. The code table is taken from
the KUBE app's own resources and cross-checked against the community
integration. If in doubt, capture `c77 & 0xFF` on your gate when it is
physically open vs closed and adjust the groupings below.
"""
from __future__ import annotations

# c77 (& 0xFF) door-status codes, from the KUBE app resources.
DOOR_STATUS_LABELS: dict[int, str] = {
    0: "Door stopped",
    1: "Opening",
    2: "Open",
    3: "Waiting reclosing timeout",
    4: "Partial opening",
    5: "Partial open reached",
    6: "Waiting for partial reclosing",
    7: "Closing",
    8: "Closed",
    9: "Partial closing",
    10: "Photocell 1 activated while closing, reopening",
    11: "Photocell 2 activated, movement stopped",
    12: "Executed stop while opening",
    13: "Executed stop while closing",
    14: "Safety edge activated during movement",
    15: "Leaf 1 impact with obstacle",
    16: "Leaf 2 impact with obstacle",
    17: "Leaf 1 impact with obstacle",
    18: "Leaf 2 impact with obstacle",
    19: "Photocells malfunction detected",
    20: "Limit switch malfunction detected",
    21: "Safety edge malfunction detected",
    22: "Realignment, searching for limit switches",
    23: "Power supply sag",
    24: "Leaf 1 opening",
    25: "Leaf 1 stop in opening",
    26: "Leaf 2 opening",
    27: "Leaf 1 and 2 stop in opening",
    28: "Leaf 2 stop in opening",
    29: "Leaf 1 closing",
    30: "Leaf 2 closing",
    31: "Leaf 2 stop in closing",
    32: "Limit switch error: is leaf half open?",
    33: "Error learning generic",
    34: "Error learning, procedure stopped",
    35: "Error learning abort",
    36: "Error learning safety settings",
    40: "Aeration opening",
    41: "Stop in aeration",
    42: "Waiting for aeration reclosing",
}

_OPENING = {1, 4, 22, 24, 26, 40}
_CLOSING = {7, 9, 29, 30}
_OPEN = {2, 5}
_CLOSED = {8}


def label(code: int) -> str:
    return DOOR_STATUS_LABELS.get(code, f"Unknown ({code})")


def is_opening(code: int) -> bool:
    return code in _OPENING


def is_closing(code: int) -> bool:
    return code in _CLOSING


def is_open(code: int) -> bool:
    return code in _OPEN


def is_closed(code: int) -> bool:
    return code in _CLOSED


def ha_cover_state(code: int) -> str:
    if is_opening(code):
        return "opening"
    if is_closing(code):
        return "closing"
    if is_closed(code):
        return "closed"
    return "open"  # safest default for a gate in an indeterminate state


# ---- convenience accessors over a full status dict (status["cpar"]) ----
def _cpar(status: dict) -> dict:
    return status.get("cpar") or {}


def door_status(status: dict) -> int | None:
    """The c77 low byte, or None if not read yet."""
    c77 = _cpar(status).get("c77")
    return (int(c77) & 0xFF) if c77 is not None else None


def door_label(status: dict) -> str | None:
    code = door_status(status)
    return None if code is None else label(code)


def gate_is_closed(status: dict) -> bool | None:
    code = door_status(status)
    if code is None:
        return None
    return is_closed(code)


def gate_is_open(status: dict) -> bool | None:
    closed = gate_is_closed(status)
    return None if closed is None else not closed


def gate_is_opening(status: dict) -> bool | None:
    code = door_status(status)
    return None if code is None else is_opening(code)


def gate_is_closing(status: dict) -> bool | None:
    code = door_status(status)
    return None if code is None else is_closing(code)


def light_is_on(status: dict) -> bool | None:
    """Courtesy light: c76 bit 25 (manual light activation)."""
    c76 = _cpar(status).get("c76")
    if c76 is None:
        return None
    return bool((int(c76) >> 25) & 0x1)


def total_cycles(status: dict) -> int | None:
    v = _cpar(status).get("c6A")
    return int(v) if v is not None else None


def cycles_to_maintenance(status: dict) -> int | None:
    v = _cpar(status).get("c6B")
    return int(v) if v is not None else None
