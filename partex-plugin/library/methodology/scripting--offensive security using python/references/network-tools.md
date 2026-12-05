# Network tools and scanning

## Contents

- Library selection
- ARP and host discovery
- Port scanning
- Service fingerprinting
- Packet crafting with Scapy
- Output and safe operation

## Library selection

| Need | Library |
|---|---|
| Packet crafting, ARP, ICMP, raw layer work | `scapy` |
| High-level TCP/UDP sockets | `socket` (stdlib) |
| Nmap integration from Python | `python-nmap` |
| Async network I/O for fast scanning | `asyncio` + `asyncio.open_connection` |
| SSH automation | `paramiko` |
| HTTP(S) requests | `requests` or `httpx` |

Use `scapy` when you need to control packet fields directly. Use `python-nmap` when you want Nmap's detection logic without reimplementing it. Use `asyncio` for high-volume port scanning where threading overhead matters.

## ARP and host discovery

ARP scanning identifies live hosts on the local subnet by sending ARP requests and collecting replies.

```python
from scapy.all import ARP, Ether, srp

def arp_scan(target_range: str, timeout: float = 2.0) -> list[dict]:
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_range)
    answered, _ = srp(packet, timeout=timeout, verbose=False)
    return [{"ip": r.psrc, "mac": r.hwsrc} for _, r in answered]
```

Key points:
- `srp` sends at layer 2; requires root/admin privileges.
- `timeout` should be tuned to the network — too low misses slow responders, too high wastes time.
- Returns only hosts that replied; silence is not proof of absence.
- Use `pdst="192.168.1.0/24"` for a subnet range.

## Port scanning

TCP connect scan (no raw sockets required):

```python
import socket
from concurrent.futures import ThreadPoolExecutor

def tcp_connect_scan(host: str, ports: list[int], timeout: float = 1.0) -> list[int]:
    open_ports = []
    def probe(port):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                open_ports.append(port)
        except (ConnectionRefusedError, TimeoutError, OSError):
            pass
    with ThreadPoolExecutor(max_workers=100) as ex:
        ex.map(probe, ports)
    return sorted(open_ports)
```

SYN scan with Scapy (requires raw sockets):

```python
from scapy.all import IP, TCP, sr1, conf
conf.verb = 0

def syn_scan(host: str, ports: list[int], timeout: float = 1.0) -> list[int]:
    open_ports = []
    for port in ports:
        pkt = IP(dst=host) / TCP(dport=port, flags="S")
        resp = sr1(pkt, timeout=timeout)
        if resp and resp.haslayer(TCP) and resp[TCP].flags == 0x12:  # SYN-ACK
            open_ports.append(port)
            # Send RST to close cleanly
            sr1(IP(dst=host) / TCP(dport=port, flags="R"), timeout=0.5)
    return open_ports
```

Rate-limit port scans against production: add `time.sleep(0.05)` between probes or use a semaphore to cap concurrency. Unthrottled scans are noisy and may trigger IDS alerts.

## Service fingerprinting

Banner grabbing — the simplest fingerprint:

```python
import socket

def grab_banner(host: str, port: int, timeout: float = 3.0) -> str | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(b"\r\n")
            return s.recv(1024).decode(errors="replace").strip()
    except OSError:
        return None
```

For HTTP services, use `requests` and inspect `Server`, `X-Powered-By`, and `Via` headers. For TLS, use `ssl.get_server_certificate` plus `cryptography` to parse the certificate CN and SANs.

For comprehensive service detection, delegate to Nmap via `python-nmap`:

```python
import nmap

def nmap_service_scan(host: str, ports: str = "1-1024") -> dict:
    nm = nmap.PortScanner()
    nm.scan(host, ports, arguments="-sV --version-intensity 5")
    return nm[host] if host in nm.all_hosts() else {}
```

## Packet crafting with Scapy

Scapy builds packets layer by layer using `/` as the composition operator:

```python
from scapy.all import IP, TCP, UDP, ICMP, Raw, send, sr1

# ICMP ping
resp = sr1(IP(dst="10.0.0.1") / ICMP(), timeout=2, verbose=False)

# Custom TCP packet with payload
pkt = IP(dst="10.0.0.1") / TCP(dport=80, flags="S") / Raw(load=b"GET / HTTP/1.0\r\n\r\n")
```

Use `send` for fire-and-forget. Use `sr1` for send-and-receive-one. Use `srp` for layer-2 send-and-receive. Use `sniff` with a `filter` argument for packet capture.

Never send crafted packets to hosts outside the authorized target range.

## Output and safe operation

Always produce structured output. Minimum fields per discovered host/port:

```python
{
    "target": "192.168.1.10",
    "port": 22,
    "state": "open",
    "banner": "SSH-2.0-OpenSSH_8.4",
    "scan_time": "2025-01-15T14:32:00Z"
}
```

Write results to a file as newline-delimited JSON so incomplete runs are still useful:

```python
import json, sys
def write_result(result: dict, out=sys.stdout):
    print(json.dumps(result), file=out, flush=True)
```

Add a `--dry-run` flag to any scan script that prints targets and parameters without sending packets. Use it to validate scope before a live run.
