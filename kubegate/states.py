"""Gate state decoding (the `cstate`/`rstate` field in the `cinf` status frame).

Code table adapted from the KUBE central firmware (also surfaced by the
community HA integration). Treat the open/closed grouping as the mapping to
verify per firmware: capture `cinf.cstate` on your gate when it is physically
open vs closed and adjust `is_open` / `is_closed` if needed.
"""
from __future__ import annotations

CSTATE_LABELS: dict[int, str] = {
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
    17: "Leaf 1 impact with obstacle",
    24: "Leaf 1 opening",
    25: "Leaf 1 stop in opening",
    26: "Leaf 2 opening",
    27: "Leaf 1 and 2 stop in opening",
    28: "Leaf 2 stop in opening",
    29: "Leaf 1 closing",
    30: "Leaf 2 closing",
    31: "Leaf 2 stop in closing",
    32: "Limit switch error: is leaf half open?",
    34: "Error learning, procedure stopped",
    40: "Aeration opening",
    42: "Waiting for aeration reclosing",
}

_OPENING = {1, 4, 24, 26, 40}
_CLOSING = {7, 9, 29, 30}
_OPEN = {2, 5}
_CLOSED = {8}


def label(cstate: int) -> str:
    return CSTATE_LABELS.get(cstate, f"Unknown ({cstate})")


def is_opening(cstate: int) -> bool:
    return cstate in _OPENING


def is_closing(cstate: int) -> bool:
    return cstate in _CLOSING


def is_open(cstate: int) -> bool:
    return cstate in _OPEN


def is_closed(cstate: int) -> bool:
    return cstate in _CLOSED


def ha_cover_state(cstate: int) -> str:
    """Map to a Home Assistant cover state string."""
    if is_opening(cstate):
        return "opening"
    if is_closing(cstate):
        return "closing"
    if is_open(cstate):
        return "open"
    if is_closed(cstate):
        return "closed"
    return "open"  # safest default for a gate in an indeterminate/stopped state


# --- live gate position (this firmware) ---
# cinf.cstate is static (always 17); the reliable open/closed signal is the
# receiver output state in the `cgrp` frame: r6 == 0 -> closed, else -> open.
def gate_is_closed(status: dict) -> bool | None:
    cgrp = status.get("cgrp") or {}
    r6 = cgrp.get("r6")
    if r6 is None:
        return None
    return r6 == 0


def gate_is_open(status: dict) -> bool | None:
    closed = gate_is_closed(status)
    return None if closed is None else not closed
