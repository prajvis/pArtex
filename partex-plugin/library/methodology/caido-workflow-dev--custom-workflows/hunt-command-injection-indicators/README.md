# Command Injection Indicators

**ID:** `hunt-command-injection-indicators`
**Category:** Injection
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies command injection attack surface and evidence of successful command execution by analysing both request parameters and response bodies. Covers four complementary signals: shell/interpreter error messages leaked in responses, OS command output patterns confirming successful injection, command-injection-prone parameter names paired with suspicious operator/path values in the request, and Windows/Unix command output signatures. References `skills/command-injection/`.

## Detection criteria

- **Shell error patterns in response:** `/bin/sh: command not found`, `/bin/bash: No such file or directory`, `sh: 1: not found`, `sh: line N:`, Windows `'...' is not recognized as an internal or external command`, `The system cannot find the path specified`, PowerShell `is not recognized as the name of a cmdlet`, Python `SyntaxError: EOL while scanning string literal`, Python `NameError: name '...' is not defined`
- **OS command output in response:** Unix `uid=N(user) gid=N(group)`, `total N\ndrwx` (ls), Windows `Volume in drive`, `Directory of C:\`, `N File(s) bytes`, `Microsoft Windows [Version ...]`
- **Suspicious parameter names with operator-containing values:** Parameters named `cmd`, `exec`, `command`, `execute`, `ping`, `query`, `jump`, `code`, `reg`, `do`, `func`, `arg`, `option`, `load`, `process`, `step`, `read`, `feature`, `exe`, `module`, `payload`, `run`, `print`, `shell`, `daemon`, `upload`, `dir`, `action`, `log`, `ip`, `cli`, `hostname` — only flagged when the parameter value contains shell operators (`|`, `;`, `&&`, `||`, `$(`, backtick, `%0a`, `%0d`) or starts with a filesystem path
- **Command-injection-prone parameter name only (low confidence):** Same parameter names, value present but without explicit operators

## Signal output

- **Title:** `DETECT: Command Injection Error in Response (<error type>)`, `DETECT: Command Output in Response (<output type>)`, `DETECT: Command-Injection-Prone Parameter with Suspicious Value`, `DETECT: Command-Injection-Prone Parameter Name`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-command-injection:<host>:<path>:<slug>`

## False positive rate

**Low for High/Medium confidence signals** — shell error patterns are highly distinctive and rarely appear in normal application responses. OS command output patterns are equally specific. Parameter-name-only detection (Low confidence) has higher FP rate as parameter names like `action`, `do`, or `log` are common in web frameworks without injection risk.

## Next steps

- For shell error findings: test blind injection with time-based payloads (`; sleep 5`, `| ping -c 5 collaborator`) and OOB callbacks
- For command output findings: exploit confirmed injection — enumerate users, read `/etc/passwd`, test for reverse shell
- For parameter surface findings: fuzz with all common separators (`;`, `|`, `&`, `&&`, `||`, backtick, `$()`, newline injection `%0a`)
- Chain with `hunt-lfi-response-patterns` — applications vulnerable to command injection often also have LFI
- Use collaborator/interactsh for blind/OOB confirmation before assuming clean responses indicate immunity

## Community workflow overlap

The OWASP Top 25 community workflow flags some of the same parameter names (e.g., `cmd`, `exec`) purely by name matching. This workflow complements it by: (1) analysing response error/output patterns that the community workflow ignores, and (2) requiring parameter values to contain shell operator or path characters before raising Medium confidence, reducing noise.
