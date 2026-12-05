---
name: ffuf-web-fuzzing
description: "ffuf web fuzzing — directory brute-forcing, file discovery, subdomain enum, param fuzzing, auth fuzzing w/ raw requests. Covers auto-calibration, clusterbomb/pitchfork/sniper modes, response filtering. Keywords: content discovery."
---

# FFUF — Web Fuzzing Router

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**


FFUF is fast Go-based web fuzzer for content discovery, parameter fuzzing, vhost enumeration, authenticated brute-forcing. `FUZZ` keyword replaced from wordlist; multi-wordlist modes (`clusterbomb`, `pitchfork`, `sniper`) cover combinatorial scenarios.

## Reconnaissance & Detection

| Signal | Use ffuf for |
|--------|-------------|
| Unknown content tree, no sitemap | Directory and file discovery |
| Wildcard DNS or vhost-routed app | Subdomain / virtual-host enumeration |
| API with no published spec | Parameter name discovery on visible endpoints |
| Authenticated app with bearer/session auth | Raw-request fuzzing for IDOR, hidden endpoints |
| Login form with no CAPTCHA, generous rate | Credential brute-force (within program rules) |

**Don't use ffuf when** target offers Swagger/OpenAPI spec (parse directly), app exposes GraphQL introspection (use that), or program forbids brute-force traffic. Use `hidden-parameters` and `brute-force-rate-limit-bypass` for adjacent scopes.

## Exploitation Decision Tree

| Scenario | Pattern | Reference |
|----------|---------|-----------|
| Directory / file discovery | `ffuf -w wordlist.txt -u https://target/FUZZ -ac` | [ffuf-command-cookbook.md § Use Cases](references/ffuf-command-cookbook.md) |
| Subdomain enumeration (DNS) | `ffuf -w subs.txt -u https://FUZZ.target.com -ac` | [ffuf-command-cookbook.md](references/ffuf-command-cookbook.md) |
| Virtual host (Host header) | `ffuf -w subs.txt -u https://target.com -H "Host: FUZZ.target.com" -fs <baseline>` | [ffuf-command-cookbook.md](references/ffuf-command-cookbook.md) |
| Parameter name discovery | `ffuf -w params.txt -u "https://target/page?FUZZ=test" -ac` | [ffuf-command-cookbook.md](references/ffuf-command-cookbook.md) |
| Authenticated endpoint fuzzing (JWT, session, CSRF) | `ffuf --request req.txt -w wordlist.txt -ac` | [ffuf-authenticated-fuzzing.md](references/ffuf-authenticated-fuzzing.md) |
| IDOR ID enumeration (auth required) | `ffuf --request req.txt -w numbers.txt -ac -mc 200 -fw 100-200` | [ffuf-authenticated-fuzzing.md](references/ffuf-authenticated-fuzzing.md) |
| Multiple FUZZ positions | clusterbomb / pitchfork / sniper modes | [ffuf-command-cookbook.md § Multi-wordlist Modes](references/ffuf-command-cookbook.md) |
| WAF / rate-limit blocking scan | Lower `-rate`, add `-p` jitter, rotate UA, route via proxy chain | [ffuf-troubleshooting.md](references/ffuf-troubleshooting.md) |
| Too much noise in results | Add `-ac` (auto-calibration); filter by size `-fs`; regex `-fr` | [ffuf-troubleshooting.md](references/ffuf-troubleshooting.md) |
| Need wordlist recommendations | SecLists by category | [resources/WORDLISTS.md](resources/WORDLISTS.md) |
| Need authenticated request templates | JWT / OAuth / session-cookie / API-key examples | [resources/REQUEST_TEMPLATES.md](resources/REQUEST_TEMPLATES.md) |
| Vulnerability surface scanning (SQLi/XSS reflection) | Match regex on response body to flag indicators; confirm separately | [ffuf-command-cookbook.md § Vulnerability Probing](references/ffuf-command-cookbook.md) |

## Methodology

1. **Pick right wordlist for scope**: SecLists Discovery/Web-Content for directories, Discovery/DNS for subdomains, Discovery/Web-Content/burp-parameter-names.txt for params. Wordlist quality dominates results — see `resources/WORDLISTS.md`.
2. **Calibrate baseline first**: Run single known-bad request (`ffuf -w <(echo "definitely_not_real_99999") -u https://target/FUZZ -mc all`) to learn baseline status / size / words. Use to set filters (`-fs`, `-fc`, `-fw`). Auto-calibration (`-ac`) handles common case automatically — should be default.
3. **Pick request mode**: Simple unauth GET → flag-based (`-u`, `-X`, `-d`, `-H`). Authenticated, multi-header, JSON body, or CSRF-protected → raw request file via `--request`. See `references/ffuf-authenticated-fuzzing.md`.
4. **Tune for target's tolerance**: Production targets get `-rate` and `-p` jitter; lab targets can use `-t 100`. Program publishes rate limits → respect them. Responses degrade → throttle further before continuing.
5. **Save and analyse**: Always `-o results.json -of json`. Use `resources/ffuf_helper.py analyze results.json` (or grep on size/status anomalies) to surface interesting endpoints — admin, api, backup, config, `.git`, `.env`, debug, console, error pages with stack traces or version banners.
6. **Pivot on findings**: Interesting endpoint becomes next FUZZ target — recurse manually, fuzz params on it, switch to authenticated mode, etc. ffuf is discovery primitive, not final answer.

> **Adapt to context.** Methodology is preferred starting framework, not rigid checklist. Auto-calibration (`-ac`) is recommended default but not mandatory — if you specifically need raw output to spot low-volume anomaly, omit it. Methodology order: if you have baseline from prior recon, skip step 2; if target is known dev environment, skip stealth tuning. Pick flags that fit situation.

## Technique Reference Index

### Command and Workflow Guides

| Reference | Covers |
|-----------|--------|
| [ffuf-command-cookbook.md](references/ffuf-command-cookbook.md) | All command patterns: discovery, parameter, body, header, vhost, vuln-probe, batch, proxy, encoding, output, config |
| [ffuf-authenticated-fuzzing.md](references/ffuf-authenticated-fuzzing.md) | `--request` raw HTTP file workflow, IDOR enumeration, multi-FUZZ positions, CSRF gotchas |
| [ffuf-troubleshooting.md](references/ffuf-troubleshooting.md) | False positives, slow scans, blocking, missing results, FUZZ-not-replaced, recursion bounds, result analysis |

### Wordlists and Templates

| Reference | Covers |
|-----------|--------|
| [resources/WORDLISTS.md](resources/WORDLISTS.md) | SecLists picks per scenario, file extensions, recommended combinations |
| [resources/REQUEST_TEMPLATES.md](resources/REQUEST_TEMPLATES.md) | Pre-built req.txt templates for JWT, OAuth, session-cookie, API-key auth |
| [resources/wordlists/](resources/wordlists/) | Bundled wordlists shipped with this skill |

### Helper Scripts

| Script | Purpose |
|--------|---------|
| `resources/ffuf_helper.py analyze <results.json>` | Surface anomalies (status / size / timing outliers) in ffuf JSON output |
| `resources/ffuf_helper.py create-req -o req.txt -m <METHOD> -u <URL> -H <HDR> -d <BODY>` | Generate raw-request templates from CLI args |
| `resources/ffuf_helper.py wordlist -o ids.txt -t numbers -s 1 -e 10000` | Generate numeric wordlists for IDOR enumeration |

## External Resources

- ffuf source / wiki: https://github.com/ffuf/ffuf
- SecLists wordlists: https://github.com/danielmiessler/SecLists
- Practice lab: http://ffuf.me
