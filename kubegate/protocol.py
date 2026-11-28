"""KUBE application-layer frames.

Frame wire format (before XOR):  @LLLL<body>#
  LLLL = uppercase hex length of <body> (4 chars)
  body = <name> or <name>={json}

The same frames are used over BLE (XOR-encrypted) and over the cloud relay
(RSA-encrypted), so this module is transport-agnostic.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .const import CENTRAL_CMD

_FRAME_RE = re.compile(rb"@([0-9A-Fa-f]{4})(.*?)#", re.S)


def build_frame(body: str) -> bytes:
    b = body.encode("utf-8")
    return b"@" + f"{len(b):04X}".encode("ascii") + b + b"#"


def action_frame(val: int) -> bytes:
    """Gate action frame, e.g. open/close/pedestrian/light (val from const.ACTIONS)."""
    body = "cact=" + json.dumps({"cmd": CENTRAL_CMD, "val": val}, separators=(",", ":"))
    return build_frame(body)


def info_frame() -> bytes:
    return build_frame("cinf")


def group_frame() -> bytes:
    return build_frame("cgrp")


def data_frame() -> bytes:
    return build_frame("cdat")


def cpar_frame(par: str) -> bytes:
    """Request a device parameter, e.g. cpar={"par":"c77.1"} (gate door status)."""
    return build_frame('cpar={"par":"' + par + '"}')


def init_frame() -> bytes:
    return build_frame("kbinf")


def iter_frames(buffer: bytes):
    """Yield (name, payload) for each complete frame in buffer; returns leftover.

    payload is a parsed dict when the body is `name={json}`, else None.
    Use the returned leftover as the prefix for the next chunk.
    """
    out = []
    pos = 0
    for m in _FRAME_RE.finditer(buffer):
        pos = m.end()
        body = m.group(2)
        name, _, rest = body.partition(b"=")
        payload: Any = None
        if rest:
            try:
                payload = json.loads(rest.decode("utf-8", "ignore"))
            except (ValueError, UnicodeDecodeError):
                payload = rest.decode("utf-8", "ignore")
        out.append((name.decode("ascii", "ignore"), payload))
    return out, buffer[pos:]
