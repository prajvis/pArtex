# Security automation pipelines

## Contents

- Pipeline design principles
- API integration patterns
- Third-party tool integration
- Reliability and error handling
- Monitoring and output

## Pipeline design principles

A security automation pipeline is a chain of steps where each step takes structured input, performs a bounded action, and produces structured output. Design rules:

- **Single responsibility per step:** each function or module does one thing. A step that scans, enriches, and reports cannot be tested or debugged independently.
- **Explicit input/output contracts:** define the schema of what each step accepts and returns. Use dataclasses or TypedDict annotations. A pipeline that passes raw strings between steps will break silently.
- **Idempotent where possible:** running a step twice on the same input should produce the same output or safely detect it has already run.
- **Fail loudly at boundaries:** validate input at the start of each step. Do not let malformed data propagate — catch it at the step that received it.

```python
from dataclasses import dataclass

@dataclass
class ScanTarget:
    host: str
    ports: list[int]
    authorized: bool

@dataclass
class ScanResult:
    target: str
    open_ports: list[int]
    banners: dict[int, str]
    scan_time: str  # ISO 8601
    errors: list[str]
```

## API integration patterns

Most threat intel and security APIs follow a common pattern: authenticate once, query by indicator, parse the response. Template:

```python
import os, requests, time
from functools import lru_cache

class ThreatIntelClient:
    def __init__(self, base_url: str, api_key: str, rate_limit_rps: float = 1.0):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers["X-API-Key"] = api_key
        self._min_interval = 1.0 / rate_limit_rps
        self._last_call = 0.0

    def _throttle(self):
        elapsed = time.monotonic() - self._last_call
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last_call = time.monotonic()

    def query(self, endpoint: str, params: dict = None) -> dict:
        self._throttle()
        resp = self.session.get(f"{self.base_url}/{endpoint}", params=params, timeout=10)
        resp.raise_for_status()
        return resp.json()
```

Always read the API key from the environment, not from the script:

```python
api_key = os.environ["VIRUSTOTAL_API_KEY"]  # not hardcoded
```

Common security APIs and their primary use in pipelines:

| API | Use case | Key rate limit |
|---|---|---|
| VirusTotal | File/URL/IP reputation | 4 requests/min (free) |
| AbuseIPDB | IP reputation, abuse score | 1 000/day (free) |
| Shodan | Host exposure, open ports | 1 req/s (free) |
| GreyNoise | Distinguish scanner vs targeted | varies |
| AlienVault OTX | IOC lookup, pulse feeds | 10 000/hour |
| NVD API | CVE CVSS scores, CPE | 5/30s (no key); 50/30s (key) |
| CISA KEV | Known exploited CVEs | public JSON, no rate limit |

## Third-party tool integration

Wrap CLI tools using `subprocess` with explicit argument lists — never shell=True with user-controlled input:

```python
import subprocess, json, shutil

def run_nmap(target: str, ports: str = "1-1024", extra_args: list[str] = None) -> dict:
    if not shutil.which("nmap"):
        raise RuntimeError("nmap not found in PATH")
    cmd = ["nmap", "-sV", "-oJ", "-", "-p", ports] + (extra_args or []) + [target]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"nmap error: {result.stderr[:200]}")
    return json.loads(result.stdout)
```

Never construct the command with f-string interpolation of untrusted input — use a list and let subprocess handle quoting.

For tools that produce non-JSON output (e.g., older Nmap XML, nikto), use `subprocess.PIPE` and parse with `xml.etree.ElementTree` or regex. Define the parsing in a dedicated function separate from the invocation.

Metasploit integration via `pymetasploit3`:

```python
from pymetasploit3.msfrpc import MsfRpcClient

def run_msf_auxiliary(host: str, port: int, module: str) -> list[dict]:
    client = MsfRpcClient("msf_password", server="127.0.0.1", port=55553, ssl=False)
    exploit = client.modules.use("auxiliary", module)
    exploit["RHOSTS"] = host
    exploit["RPORT"] = port
    job_id = exploit.execute(payload="none")
    # Poll for completion then collect results from client.jobs or console
    return []  # parse actual job output
```

Metasploit RPC requires `msfrpcd` running. Treat all Metasploit interactions as requiring explicit authorization — modules that run exploits, not just scanners.

## Reliability and error handling

Pipeline steps fail. Design for partial completion:

```python
import json, pathlib

class PipelineCheckpoint:
    def __init__(self, path: str):
        self.path = pathlib.Path(path)
        self._data = json.loads(self.path.read_text()) if self.path.exists() else {}

    def is_done(self, key: str) -> bool:
        return key in self._data

    def save(self, key: str, result):
        self._data[key] = result
        self.path.write_text(json.dumps(self._data, indent=2))
```

Use the checkpoint to skip completed targets on re-run. This makes long-running pipelines resumable without reprocessing expensive API calls.

**Retry with backoff for transient errors:**

```python
import time, requests
from requests.exceptions import RequestException

def with_retry(fn, max_attempts: int = 3, base_delay: float = 2.0):
    for attempt in range(max_attempts):
        try:
            return fn()
        except RequestException as e:
            if attempt == max_attempts - 1:
                raise
            time.sleep(base_delay * (2 ** attempt))
```

**Circuit breaker:** after 3 consecutive failures for a target, skip it and log it as degraded rather than blocking the whole pipeline.

## Monitoring and output

Write pipeline output in a format that can be queried later:

```python
import json, sys
from datetime import datetime, timezone

def emit(record: dict, stream=sys.stdout):
    record.setdefault("emitted_at", datetime.now(timezone.utc).isoformat())
    print(json.dumps(record), file=stream, flush=True)
```

Pipe to `jq` for filtering: `python pipeline.py | jq 'select(.open_ports | length > 0)'`

At the end of a pipeline run, print a summary: total targets processed, findings count by severity, errors, and skipped targets. A pipeline that exits silently on partial failure is not useful in a security context.
