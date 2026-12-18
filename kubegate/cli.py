"""Tiny CLI: scan for modules, read status, and send gate actions over BLE.

    python -m kubegate.cli scan
    python -m kubegate.cli status --addr <ADDR> --passkey 0000000000012345
    python -m kubegate.cli open   --addr <ADDR> --passkey 0000000000012345
"""
from __future__ import annotations

import argparse
import asyncio

from .ble import KubeBleDevice, discover
from .const import ACTIONS


async def _run(args) -> None:
    if args.cmd == "scan":
        for d in await discover():
            print(f"{d.address}  {d.name}")
        return

    dev = KubeBleDevice(args.addr, args.passkey)
    async with dev:
        if args.cmd == "status":
            print(await dev.refresh())
        else:  # open / close / pedestrian / light
            await dev.action(args.cmd)
            print(f"sent: {args.cmd}")
            await asyncio.sleep(1.5)
            print(dev.status.get("cinf", {}))


def main() -> None:
    p = argparse.ArgumentParser(prog="kubegate")
    p.add_argument("cmd", choices=["scan", "status", *ACTIONS])
    p.add_argument("--addr")
    p.add_argument("--passkey")
    args = p.parse_args()
    if args.cmd != "scan" and (not args.addr or not args.passkey):
        p.error("--addr and --passkey are required for this command")
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
