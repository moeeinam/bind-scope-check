"""Hosted-runner smoke: observe real, temporary loopback binds (no traffic)."""
import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from bind_scope import snapshot

ROOT = Path(__file__).parent

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(1)
        udp.bind(("127.0.0.1", 0))
        tcp_port, udp_port = tcp.getsockname()[1], udp.getsockname()[1]
        args = [sys.executable, str(ROOT / "bind_scope.py"), "capture",
                "--port", str(tcp_port), "--port", str(udp_port)]
        p = subprocess.run(args, capture_output=True, timeout=130)
        if p.returncode:
            raise RuntimeError(f"native collector exited {p.returncode}: {p.stderr.decode(errors='replace')}")
        filters, endpoints = snapshot(json.loads(p.stdout))
        assert filters == {tcp_port, udp_port}, filters
        assert ("tcp", "127.0.0.1", tcp_port) in endpoints
        assert ("udp", "127.0.0.1", udp_port) in endpoints
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp, "snapshot.json")
            before.write_bytes(p.stdout)
            p = subprocess.run([sys.executable, str(ROOT / "bind_scope.py"),
                                "review", str(before), str(before)], check=True,
                               capture_output=True, timeout=10)
            assert not json.loads(p.stdout)["changed"]
print("Native TCP/UDP loopback capture and offline unchanged review: PASS")
