---
name: pentest-lateral
description: "Lateral movement / credential access / persistence: credentials → channel → landing point — hypothesis-driven cheat sheet + library deep echelon"
allowed-tools: Read,Grep,Glob,Bash,WebFetch,WebSearch
---

# Lateral Movement / Credential Access / Persistence

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read this only after the root router selects this directory. Every entry is a check hypothesis to be verified; confirm applicability with current first-hand evidence before executing.

> **Serialization (§8):** lateral movement lanes run one at a time. They MAY be background, but MUST NOT overlap. See SKILL.md §8 serialization rule.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in lateral movement and credential access. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: You have an authorized foothold and the scope includes lateral movement; or you need credential access / persistence actions.

## Domain Decision Intuition

1. OPSEC first: zero process creation (BOF/native APIs/LOLBins); pick channels that look normal (WMI/WinRM/RDP reusing existing sessions)
2. Credentials > exploits: valid credentials + normal protocols < alert surface; exploit-based lateral movement is the noisy fallback
3. Persistence must come with artifact cleanup; log every persistence point into the ledger evidence

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/lateral-movement/tunneling-pivoting--tunneling-and-pivoting` (elite, 27/30) — Tunneling and pivoting playbook. Use when establishing network tunnels through compromised hosts including SSH tunneling, Chisel, Ligolo-ng,
- `library/lateral-movement/ad-lateral-overview--windows-lateral-movement` (elite, 26/30) — Windows lateral movement playbook. Use when pivoting between Windows hosts via PsExec, WMI, WinRM, DCOM, RDP, pass-the-hash, overpass-the-ha
- `library/cred-access/password-spraying--password-spray-methodology` (elite, 25/30) — End-to-end password spray playbook. User enumeration, lockout detection, password pattern generation, spray execution across all protocols, 
- `library/lateral-movement/linux-lateral--linux-lateral-movement` (elite, 25/30) — Linux lateral movement playbook. Use after gaining initial access to pivot across Linux hosts via SSH hijacking, credential harvesting, inte
- `library/lateral-movement/winrm-exec--winrm-pentesting` (elite, 25/30) — How to pentest Windows Remote Management (WinRM) on ports 5985/5986. Use this skill whenever the user mentions WinRM, Windows remote managem
- `library/persistence/web-backdoor-hunting--hunting-web-backdoors` (elite, 25/30) — Hunt planted webshells and backdoors across a web source tree — PHP first (also JSP, ASP, Node) — triaging a directory at scale, statically 
- `library/lateral-movement/pass-the-ticket-forgery--ad-ticket-forgery-lateral-movement` (elite, 24/30) — Active Directory Kerberos ticket use and forging workflow for authorized internal assessments: pass-the-ticket, overpass-the-hash/pass-the-k
- `library/lateral-movement/psexec-exec--windows-service-lateral-movement` (elite, 24/30) — Execute commands on remote Windows hosts via Service Control Manager (SCM) using PsExec, SMBExec, or manual service creation. Use this skill
- `library/lateral-movement/network-poisoning-mitm--network-poisoning-attack` (strong, 23/30) — 内网渗透中的网络层投毒和协议欺骗攻击方法论。当需要通过网络投毒获取 NTLM 认证、实现中间人攻击时使用。覆盖 ARP 投毒、DHCP 投毒、DHCPv6/mitm6 欺骗、DNS 欺骗、ADIDNS 记录注入、WPAD 劫持、WSUS 投毒、ICMP 重定向、NBT Name 
- `library/persistence/bootkit-rootkit-forensics--hunting-bootkits-in-efi-system-partition` (strong, 23/30) — Baseline the EFI System Partition and hunt malicious EFI binaries such as ESPecter, BlackLotus, Bootkitty, and Glupteba by mounting the ESP,
- `library/cred-access/dpapi-windows-secrets--abusing-dpapi-for-credential-access` (strong, 22/30) — Extract and decrypt Windows DPAPI-protected secrets (Credential Manager, browser logins/cookies, Wi-Fi credentials, KeePass keys) online or 
- `library/cred-access/host-cred-harvest-multi--credential-access` (strong, 22/30) — Credential extraction and capture — LSASS dumping, SAM/SECURITY hive extraction, DPAPI decryption, NTLM relay, Responder poisoning, password
…64 more: `grep -i <keyword> library/INDEX.tsv | grep lateral.md`
