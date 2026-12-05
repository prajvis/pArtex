---
name: vulnerability-scanning-and-analysis
description: Run comprehensive vulnerability scanning (Nessus/OpenVAS/Nuclei), then manually verify results, map to CVE/CVSS/CWE, and separate exploitable findings from theoretical ones; use after enumeration to build the confirmed-vulnerability list.
---

# Vulnerability Scanning & Analysis

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Scanners find candidates; you confirm them. Only scan hosts inside the signed scope/ROE — verify each target/CIDR before launching, and respect the allowed scan intensity and testing window. Authenticated and aggressive scanning are permitted in this env; note high-risk checks (DoS plugins, brute-force) that need sign-off.

## 1. Scope & config
- Load in-scope targets into the scan (import scope file — never a broad range that bleeds out of scope).
- Disable DoS/destructive plugin families unless explicitly authorized in the ROE.
- Prefer **authenticated** scans (SMB/SSH creds) when creds are available — far fewer false positives, sees missing patches. MITRE: T1595.002 (Active Scanning: Vulnerability Scanning).

## 2. Run the scanners (layer them)
```bash
# Nessus — advanced/authenticated policy, export .nessus + CSV when done
#   (GUI or nessuscli); pull results:  /opt/nessus/...  → export CSV/nessus

# OpenVAS / GVM — full & fast, or full & deep for authenticated
gvm-cli ... # or the Greenbone web UI; export report as XML/CSV

# Nuclei — template-based, great for web + known-CVE checks
nuclei -l live_http.txt -severity critical,high,medium -o nuclei.txt
nuclei -u https://10.10.10.10 -tags cve,exposure,misconfig

# Targeted NSE vuln sweep as a cross-check
nmap -sV --script vuln -oA nmap_vuln 10.10.10.10
```
Run more than one engine — they miss different things. Correlate overlapping hits (higher confidence).

## 3. Parse & normalize
Build one findings table from all sources: `host | port | finding | CVE | scanner CVSS | source | status`.
```bash
# Nuclei is line-oriented; pull CVE IDs
grep -oP 'CVE-\d{4}-\d+' nuclei.txt | sort -u
# From Nessus CSV, filter by risk
awk -F, '$4=="Critical" || $4=="High"' nessus_export.csv
```
De-duplicate: the same CVE reported by Nessus + OpenVAS + Nuclei is one finding, not three.

## 4. Manual verification — the core step
A scanner result is a hypothesis until proven. For each candidate, pick a verification tier:

- **Version-based only** (banner says vuln version): LOW confidence. Note as "reported, unverified" unless you can confirm behavior. Watch for backported patches (esp. RHEL/Debian) that keep the old version string but are patched — a classic false positive.
- **Behavioral check** (safe probe): send a benign request proving the condition (e.g. path traversal returning `/etc/passwd`, TLS handshake showing weak cipher, default cred login). MEDIUM-HIGH confidence.
- **Exploit / PoC** (authorized here): run a known PoC or Metasploit `check` action. HIGHEST confidence.
```bash
searchsploit apache 2.4.49            # find PoC for a candidate CVE
msfconsole -q -x "use <exploit>; set RHOSTS 10.10.10.10; check; exit"  # check-only first
nmap --script ssl-enum-ciphers -p443 10.10.10.10   # confirm weak TLS
```
Prefer non-destructive `check`/PoC first. Full exploitation of a live prod service = high-risk → sign-off and a maintenance window.

## 5. Map & score each confirmed finding
- **CVE**: canonical ID(s). Cross-ref NVD.
- **CVSS v3.1/v4.0**: recompute the vector for THIS environment — don't blindly trust the scanner's base score. Adjust for exposure (internet vs internal-only), auth required, and existing mitigations. Record the vector string.
- **CWE**: root cause class (e.g. CWE-89 SQLi, CWE-79 XSS, CWE-287 broken auth, CWE-522 weak creds).
- **ATT&CK**: technique it enables (e.g. T1190 Exploit Public-Facing App).
- **EPSS / KEV**: flag if in CISA KEV or high EPSS — real-world exploitation likelihood, drives priority.

## 6. Exploitable vs theoretical — the triage decision
Classify every confirmed finding:
| Class | Criteria | Report treatment |
|-------|----------|------------------|
| **Exploitable** | Verified PoC/behavior; reachable; no compensating control | High priority, full evidence, PoC steps |
| **Likely exploitable** | Vuln version confirmed + public exploit exists, not run | Report with caveat; recommend testing window |
| **Theoretical** | Version match only, no reachable path, or mitigated (WAF/segmentation/backport) | Report at reduced severity with justification |
| **False positive** | Verified patched/not applicable | Drop, but note the scanner FP for QA |

Downgrade for real mitigations; upgrade for chaining (a medium that enables a critical path).

## 7. Deliverable
Hand off a verified findings list to the reporting skill, each with: confirmed status + evidence, CVE/CVSS-vector/CWE/ATT&CK, exploitability class, and remediation. Include LOW and INFORMATIONAL items too (outdated-but-mitigated software, weak TLS, verbose banners, missing headers) — a complete posture assessment reports the small stuff, clearly labeled by severity. Keep raw scanner exports as evidence.
