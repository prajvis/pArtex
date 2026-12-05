---
name: network-enumeration-parsing
description: Parse and triage host/network enumeration output (nmap, masscan, NSE, per-service scans) into a prioritized attack surface with notes; use after any recon scan completes.
---

# Network Enumeration Parsing & Triage

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Turn raw scan output into a ranked attack surface. This is analysis, not exploitation — but everything you scan MUST already be inside the signed ROE and explicit scope of the loaded engagement. Verify the target IP/CIDR/hostname appears in the scope file BEFORE running or recommending anything against it.

## 0. Scope gate (do this first)
- Confirm the host is in `scope/in_scope.txt` (or engagement equivalent). Out-of-scope host → stop, flag it.
- Note ROE constraints: allowed scan intensity, no-touch hosts, testing window, rate limits.

## 1. Discovery & port scanning
Aggressive scanning is authorized here (unlike bug bounty). Layer fast → deep.

```bash
# Fast full-TCP sweep to find live ports (masscan, rate-limited per ROE)
masscan 10.10.10.0/24 -p1-65535 --rate 1000 -oL masscan.txt

# Full TCP connect + version + default scripts on discovered hosts
nmap -sC -sV -p- -T4 -oA nmap_full 10.10.10.10          # all 65535 TCP
nmap -sU --top-ports 200 -T4 -oA nmap_udp 10.10.10.10   # UDP top 200
nmap -sV --script "vuln" -oA nmap_vuln 10.10.10.10      # NSE vuln category
```
- `-oA` always: keeps `.nmap/.gnmap/.xml` for parsing and reporting evidence.
- MITRE: Network Service Discovery (T1046), Remote System Discovery (T1018).

## 2. Parse the raw output
```bash
# Open ports per host from greppable nmap
grep -h "Ports:" nmap_full.gnmap | awk -F'Ports: ' '{print $2}'
# Just open ports quickly
grep -oP '\d+/open' nmap_full.gnmap | sort -u
# Convert XML → HTML for the report / to searchable CSV
xsltproc nmap_full.xml -o nmap_full.html
```
Build a service inventory table: `host | port | proto | service | version | banner notes`.

## 3. Per-service enumeration & what to look for
Prioritize services that commonly yield access or creds.

**SMB (139/445)** — T1135, T1087
```bash
nxc smb 10.10.10.10 -u '' -p '' --shares          # null session
nxc smb 10.10.10.10 --gen-relay-list relay.txt    # SMB signing off = relay target
enum4linux-ng -A 10.10.10.10
```
Flag: null/guest access, readable shares, SMBv1, signing not required (relay candidate).

**LDAP (389/636)** — T1087.002
```bash
nxc ldap 10.10.10.10 -u '' -p '' --query "(objectclass=*)" ""
ldapsearch -x -H ldap://10.10.10.10 -b "dc=acme,dc=local"
```
Flag: anonymous bind, user enumeration → feed to AD analysis skill.

**RDP (3389)** — T1021.001
```bash
nmap -p3389 --script rdp-ntlm-info,rdp-enum-encryption 10.10.10.10
```
Flag: NLA disabled, weak encryption, domain/hostname leak from NTLM info.

**SNMP (161/udp)** — T1602
```bash
snmpwalk -v2c -c public 10.10.10.10
onesixtyone -c community.txt 10.10.10.10
```
Flag: default community strings (`public`/`private`) → routes, ARP, processes, users.

**HTTP/HTTPS (80/443/8080/...)** — T1595.002
```bash
whatweb http://10.10.10.10 ; nikto -h http://10.10.10.10
gobuster dir -u http://10.10.10.10 -w /usr/share/wordlists/dirb/common.txt
```
Flag: admin panels, default creds, known-CVE app versions, exposed `.git`, dir listing.

**DNS (53)** — T1590.002
```bash
dig axfr @10.10.10.10 acme.local        # zone transfer
dnsrecon -d acme.local -n 10.10.10.10
```
Flag: successful AXFR (full zone dump), internal hostnames.

**Kerberos (88)** — signals a DC. Pivot to `active-directory-analysis`.
```bash
nmap -p88 --script krb5-enum-users --script-args krb5-enum-users.realm='acme.local' 10.10.10.10
```

## 4. Prioritize the attack surface
Rank each finding by (a) likelihood of access and (b) effort:
1. **P1 – immediate access paths**: null/anonymous access, default creds, known-exploit service versions, zone transfer, relay-able SMB.
2. **P2 – credential/info sources**: SNMP community strings, LDAP enumeration, exposed source/backups.
3. **P3 – needs a foothold or creds first**: WinRM, RDP, DB ports, internal-only services.
4. **P4 – note for report**: hardening gaps (SMBv1, no signing, weak TLS) even if not exploited.

## 5. Output: the triage note
Produce a short note per host and log EVERYTHING (even benign misconfigs — this is a full posture assessment):
```
Host 10.10.10.10 (dc01.acme.local) — in scope ✔
Open: 53,88,135,139,389,445,636,3268,3389,5985
Verdict: Domain Controller. SMB signing NOT required (relay candidate).
LDAP anonymous bind allowed → user list dumped (see users.txt).
Next: run active-directory-analysis; attempt AS-REP roast on enumerated users.
Report-only: SMBv1 enabled, RDP NLA disabled.
```
Feed P1/P2 items into the relevant follow-on skill (AD analysis, vuln analysis, privesc). Save all raw `-oA`/`-oL` output as evidence for reporting.
