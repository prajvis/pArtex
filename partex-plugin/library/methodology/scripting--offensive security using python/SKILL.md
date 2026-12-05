---
name: offensive-security-using-python-skill
description: Write, adapt, and reason about Python for authorized offensive security tasks. Use when scripting or debugging network scanners, web vulnerability probes (SQLi, XSS, CSRF, SSRF, IDOR), cloud offensive tooling (AWS/Azure/GCP misconfiguration checks, metadata enumeration, IAM abuse), custom security automation pipelines, third-party tool integration (Nmap, Metasploit, Burp, OSINT APIs), threat detection scripts, and incident response automation. Also use when choosing Python libraries for a specific offensive or defensive security task.
license: MIT
compatibility: Python 3.10+. Scripts may require elevated privileges (raw sockets, packet injection) or specific library installs. Cloud scripts require valid credentials scoped to an authorized environment.
allowed_tools:
  - Bash
  - Read
  - Write
  - Glob
  - Grep
  - WebFetch
  - WebSearch
metadata:
  author: Enelass
  category: offensive-security
---

# Offensive Security Using Python Skill

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

Use Python to implement, adapt, and reason about authorized offensive security tasks. This skill routes to the right reference for the work — it does not reproduce code verbatim or serve as a Python tutorial.

## Start with authorization and context

1. Confirm the authorized target, scope, and test window before writing or running any script.
2. Identify what the script needs to do: what input it receives, what output is expected, and what side effects are permitted.
3. Check which Python libraries are available in the current environment. Do not assume a library is installed.
4. If a script requires elevated privileges (raw sockets, packet crafting) or active network interaction, say so explicitly before running.

## Select the right reference

Read only the section that matches the current task:

| Task | Reference |
|---|---|
| Network scanning, ARP, port discovery, Scapy packet work | [references/network-tools.md](references/network-tools.md) |
| Web vulnerability testing (SQLi, XSS, CSRF, SSRF, IDOR) | [references/web-exploitation.md](references/web-exploitation.md) |
| Cloud offensive: AWS/Azure/GCP enumeration, misconfiguration, IAM | [references/cloud-offensive.md](references/cloud-offensive.md) |
| Security automation pipelines, API integration, third-party tools | [references/automation-pipelines.md](references/automation-pipelines.md) |
| Custom tool design, modular architecture, library selection | [references/tool-design.md](references/tool-design.md) |
| Threat detection, log analysis, anomaly detection, incident response | [references/threat-detection.md](references/threat-detection.md) |

## Writing good offensive Python

- Prefer focused, single-purpose scripts over monolithic tools. A script that does one thing well is easier to test, audit, and adapt.
- Add rate-limiting and backoff to any script that sends network requests. Absence of a rate limit is both a safety hazard and a detection risk.
- Validate and normalize all external input (URLs, IPs, hostnames) at the script boundary. Never pass raw user input to a shell command or SQL query.
- Use structured output (JSON, CSV) so results can be piped into the next tool or stored for analysis.
- Handle connection errors, timeouts, and unexpected response codes explicitly. A script that crashes silently on a 403 wastes the test run.

## Evidence and coverage

Every script that produces findings should record: target, timestamp, input parameters, raw result, and the interpretation. A result without context is not evidence.

Treat script output as a lead until manually confirmed. An automated scan that returns "vulnerable" for a SQLi parameter means the payload reached the server — it does not mean the database was accessed. Follow [references/web-exploitation.md](references/web-exploitation.md) for reproduction steps.

## Finish deliberately

When a script completes: summarize what was tested, what was found (with raw evidence), what was not tested, and any errors or coverage gaps. If a finding requires human verification (visual rendering, authentication, out-of-band callback), say so explicitly.
