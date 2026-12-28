"""Review local socket binding drift; never infer network reachability."""
from __future__ import annotations

import argparse
import ipaddress
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

MAX_BYTES = 5 * 1024 * 1024
Endpoint = tuple[str, str, int]


def ip_parts(address: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, str]:
    host, sep, zone = address.partition("%")
    if sep and not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,64}", zone):
        raise ValueError("invalid interface zone")
    try:
        return ipaddress.ip_address(host), zone
    except ValueError as exc:
        raise ValueError("invalid numeric IP address") from exc


def endpoint(protocol: object, address: object, port: object) -> Endpoint:
    if protocol not in ("tcp", "udp") or not isinstance(address, str):
        raise ValueError("invalid protocol or address")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be an integer from 1 to 65535")
    ip, zone = ip_parts(address)
    return protocol, str(ip) + ("%" + zone if zone else ""), port


def row(e: Endpoint) -> dict:
    proto, addr, port = e
    ip, zone = ip_parts(addr)
    scope = "interface-bound" if zone else "wildcard" if ip.is_unspecified else (
        "loopback" if ip.is_loopback else "specific"
    )
    return {"protocol": proto, "address": addr, "port": port, "scope": scope}


def load_json(path: Path) -> object:
    with path.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("snapshot exceeds 5 MiB")
    return json.loads(data.decode("utf-8-sig"))


def snapshot(raw: object) -> tuple[set[int], set[Endpoint]]:
    if not isinstance(raw, dict) or type(raw.get("schema")) is not int or raw["schema"] != 1:
        raise ValueError("expected snapshot schema 1")
    ports, rows = raw.get("ports"), raw.get("endpoints")
    if not isinstance(ports, list) or not isinstance(rows, list):
        raise ValueError("ports and endpoints must be arrays")
    if any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
        raise ValueError("invalid port filter")
    selected = set(ports)
    found = set()
    for item in rows:
        if not isinstance(item, dict):
            raise ValueError("endpoint must be an object")
        e = endpoint(item.get("protocol"), item.get("address"), item.get("port"))
        if selected and e[2] not in selected:
            raise ValueError("endpoint outside snapshot port filter")
        found.add(e)
    return selected, found


def parse_ss(text: str, proto: str, family: int) -> set[Endpoint]:
    """Parse one numeric, headerless ss invocation for one protocol/family."""
    found = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        # With one protocol selected: State Recv-Q Send-Q Local Peer
        if len(parts) != 5:
            raise ValueError("unexpected ss row format")
        if proto == "tcp" and parts[0] != "LISTEN":
            raise ValueError("non-listening TCP row in listening capture")
        addr, sep, port = parts[3].rpartition(":")
        if not sep or not port.isdecimal():
            raise ValueError("invalid numeric ss endpoint")
        if addr.startswith("[") and addr.endswith("]"):
            addr = addr[1:-1]
        if addr == "*":
            addr = "0.0.0.0" if family == 4 else "::"
        e = endpoint(proto, addr, int(port))
        if ip_parts(e[1])[0].version != family:
            raise ValueError("ss address family mismatch")
        found.add(e)
    return found


def parse_windows(text: str) -> set[Endpoint]:
    raw = json.loads(text.lstrip("\ufeff"))
    if not isinstance(raw, list):
        raise ValueError("expected a Windows JSON array")
    result = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("invalid Windows endpoint row")
        result.add(endpoint(item.get("Protocol"), item.get("LocalAddress"), item.get("LocalPort")))
    return result


WINDOWS_COLLECT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$rows = @(
    Get-NetTCPConnection | Where-Object { $_.State -eq 'Listen' } |
        ForEach-Object { [pscustomobject]@{
            Protocol='tcp'; LocalAddress=$_.LocalAddress; LocalPort=[int]$_.LocalPort
        }}
    Get-NetUDPEndpoint | ForEach-Object { [pscustomobject]@{
        Protocol='udp'; LocalAddress=$_.LocalAddress; LocalPort=[int]$_.LocalPort
    }}
)
ConvertTo-Json -InputObject $rows -Compress -Depth 3
"""


def run(argv: list[str]) -> str:
    p = subprocess.run(argv, capture_output=True, timeout=30, check=False)
    if p.returncode or p.stderr.strip():
        raise ValueError(f"{argv[0]} collection failed; no snapshot produced")
    if len(p.stdout) > MAX_BYTES:
        raise ValueError("collector output exceeds 5 MiB")
    return p.stdout.decode("utf-8-sig")


def collect(system: str) -> set[Endpoint]:
    if system == "Linux":
        result = set()
        for family in (4, 6):
            for proto, flags in (("tcp", "-lt"), ("udp", "-au")):
                try:
                    result |= parse_ss(run(["ss", "-H", "-n", f"-{family}", flags]), proto, family)
                except ValueError as exc:
                    raise ValueError(f"IPv{family} {proto}: {exc}") from exc
        return result
    if system == "Windows":
        return parse_windows(run([
            "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", WINDOWS_COLLECT
        ]))
    raise ValueError("native capture supports Linux and Windows only")


def document(ports: set[int], endpoints: set[Endpoint]) -> dict:
    return {"schema": 1, "ports": sorted(ports), "endpoints": [
        row(e) for e in sorted(endpoints) if not ports or e[2] in ports
    ]}


def review(before: object, after: object) -> dict:
    bp, old = snapshot(before)
    ap, new = snapshot(after)
    if bp != ap:
        raise ValueError("snapshot port filters differ")
    added, removed = new - old, old - new
    widened = []
    for e in sorted(added):
        proto, address, port = e
        ip, zone = ip_parts(address)
        if not ip.is_unspecified or zone:
            continue
        previous = [
            x for x in sorted(old)
            if x[0] == proto and x[2] == port
            and ip_parts(x[1])[0].version == ip.version
            and (not ip_parts(x[1])[0].is_unspecified or ip_parts(x[1])[1])
        ]
        if previous:
            widened.append({"before": [row(x) for x in previous], "added_wildcard": row(e)})
    return {"schema": 1, "ports": sorted(bp), "changed": bool(added or removed),
            "added": [row(e) for e in sorted(added)],
            "removed": [row(e) for e in sorted(removed)],
            "wildcard_added_after_specific": widened,
            "note": "Local bind observations only; firewall and reachability are not inferred."}


def port_number(text: str) -> int:
    try:
        return endpoint("tcp", "127.0.0.1", int(text))[2]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be 1..65535") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser("capture", help="read local sockets; emit JSON")
    capture.add_argument("--port", type=port_number, action="append", default=[])
    compare = commands.add_parser("review", help="compare two JSON snapshots offline")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "capture":
            result = document(set(args.port), collect(platform.system()))
            code = 0
        else:
            result = review(load_json(args.before), load_json(args.after))
            code = 1 if result["changed"] else 0
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return code
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as exc:
        print(f"bind-scope: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
