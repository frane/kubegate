"""Tiny CLI: scan, status, and send gate actions over BLE; account discovery.

    python -m kubegate.cli scan
    python -m kubegate.cli discover --vendor easy --email you@example.com
    python -m kubegate.cli status  --addr <ADDR> --passkey 0000000000012345
    python -m kubegate.cli open    --addr <ADDR> --passkey 0000000000012345
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import json

from .ble import KubeBleDevice, discover
from .const import ACTIONS
from .vendors import DEFAULT_VENDOR, VENDORS


async def _discover_account(args) -> None:
    """List the account's installations. Prints structure only, never content."""
    import aiohttp

    from .cloud import KubeCloud, structure

    async with aiohttp.ClientSession() as session:
        cloud = KubeCloud(args.vendor, session)
        if args.refresh_token:
            await cloud.auth.from_refresh_token(args.refresh_token)
        else:
            await cloud.auth.sign_in_password(args.email, args.password or getpass.getpass("Password: "))
        gates = await cloud.discover(args.email or "")
    print(f"{len(gates)} installation(s) found for vendor {args.vendor!r}")
    for g in gates:
        print(f"- mac: {'yes' if g.mac else 'no'}, passkey: {'yes' if g.passkey else 'no'}, "
              f"cloud relay: {'yes' if g.gate_pem and g.esp_auth_id else 'no'}")
        print(json.dumps(structure(g.raw), indent=1))


async def _run(args) -> None:
    if args.cmd == "scan":
        for d in await discover():
            print(f"{d.address}  {d.name}")
        return
    if args.cmd == "discover":
        await _discover_account(args)
        return

    dev = KubeBleDevice(args.addr, args.passkey)
    async with dev:
        if args.cmd == "status":
            print(await dev.refresh())
        else:  # open/close/pedestrian/light
            await dev.action(args.cmd)
            print(f"sent: {args.cmd}")
            await asyncio.sleep(1.5)
            print(dev.status.get("cinf", {}))


def main() -> None:
    p = argparse.ArgumentParser(prog="kubegate")
    p.add_argument("cmd", choices=["scan", "discover", "status", *ACTIONS])
    p.add_argument("--addr")
    p.add_argument("--passkey")
    p.add_argument("--vendor", choices=sorted(VENDORS), default=DEFAULT_VENDOR)
    p.add_argument("--email")
    p.add_argument("--password", help="omit to be prompted")
    p.add_argument("--refresh-token", help="for Google/Apple accounts, instead of a password")
    args = p.parse_args()
    if args.cmd == "discover":
        if not (args.email or args.refresh_token):
            p.error("--email (or --refresh-token) is required for discover")
    elif args.cmd != "scan" and (not args.addr or not args.passkey):
        p.error("--addr and --passkey are required for this command")
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
