# Custom security tool design

## Contents

- Design phase
- Library selection process
- Modular architecture
- Extending with external data sources
- Packaging and distribution

## Design phase

Before writing a line of code, answer these questions:

1. **What is the one thing this tool does?** If the answer has "and" in it, split the tool.
2. **What input does it accept?** IP, hostname, URL, file path, API response? Define the input schema first.
3. **What output does it produce?** Who or what consumes it — a human, a pipeline, a database?
4. **What side effects does it have?** Does it send packets, make API calls, write files, modify state? List them explicitly.
5. **What permissions does it require?** Root for raw sockets? API key? Write access to a directory?

Document the answers in a comment block at the top of the main file. This is the tool's contract.

## Library selection process

Selection criteria in order:
1. Does the stdlib cover it? (`socket`, `http.client`, `ssl`, `subprocess`, `hashlib`, `hmac`, `json`) — prefer stdlib to avoid dependency problems.
2. Is there a maintained, well-documented library with a clear license? Check `pypi.org` and the library's GitHub for last commit date and open issues.
3. Does the library's scope match the need? A library that does 80% of what you need and requires workarounds for the rest is often worse than a simpler one.
4. What is the install size and dependency tree? A tool that pulls in 20 transitive dependencies for one function is fragile.

For security tools, prefer libraries that are explicit about their behavior at the network level. `scapy` tells you exactly what packets it sends. A high-level scanner library may not.

Common library choices by domain:

| Domain | Recommended | Notes |
|---|---|---|
| Packet crafting | `scapy` | Requires root; powerful but verbose |
| HTTP/HTTPS | `requests`, `httpx` | `httpx` for async or HTTP/2 |
| HTML parsing | `beautifulsoup4` + `lxml` | Use `lxml` parser for speed |
| TLS certificate analysis | `cryptography` | Parse certs from `ssl.get_server_certificate` |
| SSH | `paramiko` | Well-maintained; covers exec, SFTP, tunnels |
| AWS | `boto3` | Official SDK; use with explicit credentials |
| Binary/protocol parsing | `construct` or `struct` | `construct` for complex binary formats |
| Async I/O | `asyncio` (stdlib) + `aiohttp` | For high-volume HTTP scanning |
| CLI argument parsing | `argparse` (stdlib) or `click` | `click` for complex multi-command tools |
| Output formatting | `rich` | Optional; adds table/progress output |

## Modular architecture

Structure a security tool as three layers:

```
cli.py          ← argument parsing, configuration, calls core
core/
  scanner.py    ← the actual security logic
  parser.py     ← parse external tool output or API responses
  reporter.py   ← format and write results
utils/
  network.py    ← shared network helpers
  validate.py   ← input validation and scope checking
```

This separation means:
- The core logic can be imported and tested without a CLI.
- The reporter can be swapped (JSON → HTML → CSV) without touching the scanner.
- Input validation happens in one place, not scattered across functions.

Example core function signature pattern:

```python
from dataclasses import dataclass
from typing import Iterator

@dataclass
class Finding:
    target: str
    type: str
    severity: str
    evidence: str
    confidence: str  # confirmed | likely | lead

def scan(targets: list[str], config: dict) -> Iterator[Finding]:
    """Yields findings as they are discovered. Never raises on individual target failure."""
    for target in targets:
        try:
            yield from _scan_one(target, config)
        except Exception as e:
            yield Finding(target=target, type="error", severity="info",
                          evidence=str(e), confidence="lead")
```

Using `Iterator[Finding]` rather than `list[Finding]` means large scans can stream results to the reporter without holding everything in memory.

## Extending with external data sources

Tools become more useful when they enrich findings with threat intel. Pattern:

```python
from functools import lru_cache
import requests

class EnrichmentClient:
    def __init__(self, api_key: str):
        self.session = requests.Session()
        self.session.headers["X-Key"] = api_key

    @lru_cache(maxsize=512)
    def enrich_ip(self, ip: str) -> dict:
        """Cache results — the same IP may appear many times in a scan."""
        try:
            resp = self.session.get(f"https://api.abuseipdb.com/api/v2/check",
                                     params={"ipAddress": ip, "maxAgeInDays": 90},
                                     timeout=5)
            resp.raise_for_status()
            return resp.json().get("data", {})
        except Exception as e:
            return {"error": str(e)}
```

Use `@lru_cache` when the same indicator may be queried multiple times in a run. Use a persistent cache (SQLite, shelve) across runs to avoid re-querying the same indicator within a short window.

Always make enrichment optional. The tool should produce useful output even when enrichment APIs are unavailable or rate-limited.

## Packaging and distribution

For a tool used within a team or engagement environment:

```
pyproject.toml         ← build metadata, dependencies
src/
  mytool/
    __init__.py
    cli.py
    core/
requirements.txt       ← pinned versions for reproducibility
README.md
```

Pin dependency versions in `requirements.txt` for offensive tools — a surprise upstream update during an engagement is a stability risk.

Provide a `--version` flag that prints the tool version and the library versions of key dependencies. This matters for engagement documentation and reproducing results.

For tools that need root (raw sockets, packet injection), document it clearly and provide a check at startup:

```python
import os, sys

def require_root():
    if os.geteuid() != 0:
        sys.exit("This tool requires root privileges for raw socket access.")
```
