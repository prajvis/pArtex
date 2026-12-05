# Threat detection and incident response

## Contents

- Detection strategy selection
- Signature-based detection
- Anomaly and statistical detection
- Real-time log analysis
- Threat hunting with Python
- Incident response automation

## Detection strategy selection

Three detection approaches serve different threat profiles:

| Approach | Best for | Limitation |
|---|---|---|
| Signature-based | Known malware, CVE exploitation, IOC matching | Misses zero-days; requires continuous signature updates |
| Anomaly detection | Insider threats, novel attack patterns, behavioral drift | Higher false-positive rate; requires a calibrated baseline |
| Behavioral analysis | Multi-stage attacks, lateral movement, abuse of legitimate tools | Complex to implement; requires correlated data sources |

Start with signature matching against known-bad IOCs. Add anomaly detection for entities (users, hosts) with an established behavioral baseline. Use behavioral analysis only when you have the data richness to support it.

## Signature-based detection

IOC matching against log or network data:

```python
import re
from dataclasses import dataclass

@dataclass
class IOC:
    type: str   # ip, domain, hash, pattern
    value: str
    severity: str
    description: str

def match_iocs(text: str, ioc_list: list[IOC]) -> list[dict]:
    matches = []
    for ioc in ioc_list:
        if ioc.type == "pattern":
            if re.search(ioc.value, text, re.IGNORECASE):
                matches.append({"ioc": ioc.value, "type": ioc.type,
                                 "severity": ioc.severity, "description": ioc.description})
        elif ioc.value.lower() in text.lower():
            matches.append({"ioc": ioc.value, "type": ioc.type,
                             "severity": ioc.severity, "description": ioc.description})
    return matches
```

Load IOCs from a structured source (MISP, OTX, CISA KEV, internal feed) rather than hardcoding them. Refresh the IOC list at the start of each analysis run.

## Anomaly and statistical detection

Anomaly detection requires a baseline. Collect normal behavior first, then flag deviations.

**Z-score for numerical metrics** (login count, bytes transferred, failed auth attempts):

```python
import statistics

def zscore_anomalies(series: list[float], threshold: float = 3.0) -> list[tuple[int, float]]:
    """Returns (index, value) pairs where the z-score exceeds threshold."""
    if len(series) < 3:
        return []
    mean = statistics.mean(series)
    stdev = statistics.stdev(series)
    if stdev == 0:
        return []
    return [(i, v) for i, v in enumerate(series) if abs((v - mean) / stdev) > threshold]
```

**Isolation Forest for multi-dimensional data** (requires `scikit-learn`):

```python
from sklearn.ensemble import IsolationForest
import numpy as np

def detect_anomalies(feature_matrix: np.ndarray, contamination: float = 0.05) -> np.ndarray:
    """Returns -1 for anomalies, 1 for normal. contamination is the expected anomaly fraction."""
    model = IsolationForest(contamination=contamination, random_state=42)
    return model.fit_predict(feature_matrix)
```

Always validate anomaly detection on labeled data before deploying in production. A model with no ground truth is generating leads, not detections.

## Real-time log analysis

Parse structured logs (JSON, syslog, Windows Event Log) for security-relevant patterns:

```python
import json, sys
from datetime import datetime

SUSPICIOUS_PATTERNS = [
    r"(?i)(cmd\.exe|powershell|bash)\s.*-[eE][nN][cC]",  # encoded commands
    r"(?i)(wget|curl)\s.*(http|ftp)://",                  # download via shell
    r"(?i)net\s+user\s+.*/add",                           # user creation
    r"(?i)shadow|/etc/passwd",                            # credential file access
]
COMPILED = [re.compile(p) for p in SUSPICIOUS_PATTERNS]

def analyze_log_line(line: str) -> dict | None:
    """Returns a finding dict if the line matches a suspicious pattern, else None."""
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        record = {"raw": line}
    text = json.dumps(record)
    for pat in COMPILED:
        if pat.search(text):
            return {"timestamp": record.get("timestamp", datetime.utcnow().isoformat()),
                    "pattern": pat.pattern, "record": record}
    return None
```

For Windows Event Logs, use `python-evtx` to parse `.evtx` files offline, or subscribe to the Windows Event Log API via `win32evtlog` (pywin32) for live monitoring.

For high-volume log streams, use generator-based processing to avoid loading everything into memory:

```python
def stream_findings(log_path: str):
    with open(log_path) as f:
        for line in f:
            finding = analyze_log_line(line.rstrip())
            if finding:
                yield finding
```

## Threat hunting with Python

Threat hunting is hypothesis-driven: form a specific hypothesis about attacker behavior, then query your data to confirm or refute it.

Example hypothesis: "An attacker is using legitimate admin tools (Living off the Land) to move laterally."

Query Windows process creation events for known LOLBAS binaries:

```python
LOLBAS = {"certutil.exe", "regsvr32.exe", "mshta.exe", "wscript.exe",
           "cscript.exe", "rundll32.exe", "installutil.exe"}

def hunt_lolbas(events: list[dict]) -> list[dict]:
    """events: list of Windows Event ID 4688 (process creation) records"""
    return [
        e for e in events
        if e.get("ProcessName", "").lower().split("\\")[-1] in LOLBAS
        and e.get("ParentProcessName", "").lower() not in ("services.exe", "svchost.exe")
    ]
```

Refine the hypothesis based on results. "No results" is useful — it means this technique was not used on the examined hosts during the examined period (within the data coverage).

## Incident response automation

Automate the first-response data collection steps to reduce dwell time:

```python
import subprocess, json, platform
from datetime import datetime, timezone

def collect_host_triage() -> dict:
    """Collect volatile data from the current host. Run with appropriate permissions."""
    triage = {"collected_at": datetime.now(timezone.utc).isoformat(), "platform": platform.system()}
    if platform.system() == "Linux":
        triage["netstat"] = subprocess.run(["ss", "-tulpn"], capture_output=True, text=True).stdout
        triage["processes"] = subprocess.run(["ps", "aux"], capture_output=True, text=True).stdout
        triage["logins"] = subprocess.run(["last", "-n", "50"], capture_output=True, text=True).stdout
    return triage
```

For automated containment actions, require a human confirmation step before execution. An automated script that isolates a host or disables an account must not fire without operator approval:

```python
def isolate_host(hostname: str, dry_run: bool = True) -> str:
    action = f"Apply firewall rule to block all traffic on {hostname}"
    if dry_run:
        return f"[DRY RUN] Would execute: {action}"
    # Actual implementation requires operator-confirmed execution
    raise NotImplementedError("Execute only after operator confirmation")
```

Log every automated IR action with: timestamp, actor (script version + operator), action taken, target, and outcome. IR logs are evidence — they must be tamper-evident and retained for the post-incident review.
