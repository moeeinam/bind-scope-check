# Bind Scope Check

**Did the same port quietly change from loopback to all interfaces?**

A small, dependency-free operator tool: capture local TCP listeners and UDP
endpoints, then compare the binding evidence before and after a service
restart or deployment. It highlights a newly observed wildcard binding on
the same protocol, port and address family. Unlike a port list that loses
the address, it distinguishes `127.0.0.1:8080` from `0.0.0.0:8080`.

It reads the **local** socket inventory; it never probes a remote host, changes
firewall rules, terminates a process, or sends telemetry. A wildcard is not
proof that a port is accessible remotely.

## Quick start

Python 3.12, standard library only. Download or clone this repository; no
package installation required. First try the synthetic comparison.

### Ubuntu / Linux

```bash
python3 bind_scope.py review examples/before.json examples/after.json
echo $?
```

### Windows PowerShell

```powershell
py -3.12 .\bind_scope.py review .\examples\before.json .\examples\after.json
$LASTEXITCODE
```

Example abridged output (synthetic; not a real service exposure):

```json
{
  "changed": true,
  "added": [{"protocol": "tcp", "address": "0.0.0.0", "port": 8080, "scope": "wildcard"}],
  "removed": [{"protocol": "tcp", "address": "127.0.0.1", "port": 8080, "scope": "loopback"}]
}
```

Exit status: **0** unchanged / capture succeeded; **1** drift observed
(not a vulnerability verdict); **2** input or collection error, no result.
The full JSON also includes `wildcard_added_after_specific`.

## Capture pre/post on a host you administer

Use matching filters and the same host/network namespace. Compare selected
service ports so ephemeral UDP endpoints don't obscure the signal.

Linux uses the installed `ss` from iproute2 (numeric, one address family and
protocol per command). Windows uses Windows PowerShell with NetTCPIP
(`Get-NetTCPConnection` filtered to Listen and `Get-NetUDPEndpoint`).

```bash
python3 bind_scope.py capture --port 8080 --port 8443 > before.local.json
# After your separately controlled service change:
python3 bind_scope.py capture --port 8080 --port 8443 > after.local.json
python3 bind_scope.py review before.local.json after.local.json
```

```powershell
# Use UTF-8 output; the reader also accepts a UTF-8 BOM.
py -3.12 .\bind_scope.py capture --port 8080 --port 8443 | Set-Content -Encoding utf8 before.local.json
# After your separately controlled service change:
py -3.12 .\bind_scope.py capture --port 8080 --port 8443 | Set-Content -Encoding utf8 after.local.json
py -3.12 .\bind_scope.py review before.local.json after.local.json
```

Check exit status after each capture. Do not review a failed or partial
capture. Do not commit real socket inventories: local addresses and ports
can reveal infrastructure. The tool records no process names or remote peers.

## What the evidence means

- Added/removed endpoint keys are protocol, normalized IP address and port.
  Interface zones reported by the OS are preserved; an interface-bound wildcard is not a global wildcard.
  Duplicate socket rows are collapsed; process or socket counts aren't audited.
- A newly added wildcard after an existing specific bind of the same family
  is highlighted even if the old specific bind remains. A newly added
  wildcard on an entirely new port still appears in the added list.
- IPv4 and IPv6 are independent; IPv6 wildcard can also accept IPv4-mapped
  connections depending on IPV6_V6ONLY, which inventory alone does not establish.
- TCP is listening; UDP is bound with no TCP-style listening guarantee.
  Linux includes connected UDP as well. This may yield noisy ephemeral
  changes; compare a specific port list. Captures are sequential, not atomic.
- Firewall/NAT, routes, reachability, containers and other network namespaces,
  process identity, and service health are outside scope. An unchanged
  snapshot does not prove security or that a service works.
- Restricted netlink/PowerShell permissions can prevent collection. The
  tool returns 2 rather than presenting a partial set as complete.

## Tests

`python -m unittest -v` runs the deterministic parser, comparison,
validation and CLI tests. `python smoke_native.py` opens temporary
loopback-only TCP and UDP sockets and checks the actual native collector;
it sends no packets. CI runs both on Ubuntu 24.04 and Windows Server 2022.
Locally, the 22 deterministic tests passed on Debian 13 / Python 3.12.
The cloud lab denied netlink operations, so native collection was not
verified there; the CLI returned 2 and emitted no snapshot. Hosted runner results
are visible in Actions. This is not a Windows 11 or production security test.

## References

The motivation is configuration-drift review, not compliance certification.
[CIS Controls 4](https://cas.docs.cisecurity.org/en/latest/source/Controls4/)
describes ongoing secure configuration management.
[CISA StopRansomware Guide](https://www.cisa.gov/sites/default/files/2025-03/StopRansomware-Guide%20508.pdf)
recommends reducing unnecessary ports and checking configuration drift.

Collector references: [Microsoft Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection),
[Get-NetUDPEndpoint](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netudpendpoint),
[ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html),
[Linux IPv6 bindv6only documentation](https://docs.kernel.org/networking/ip-sysctl.html).

MIT license.
