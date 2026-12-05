---
name: network-misc-high-risk-services
description: >
  Triage for uncommon but high-impact exposed network services in authorized
  assessments: AJP/Ghostcat, distcc, X11, R-services, HP Insight, Check Point,
  Subversion, VNC edge cases, legacy admin ports, safe proof, exploit gating,
  evidence, OPSEC, and detection.
  Triggers: AJP, Ghostcat, distcc, X11, rsh, rlogin, rexec, HP Insight, Check Point, SVN, Subversion, uncommon ports, legacy service, high-risk service, searchsploit validation.
version: 1.0.0
action_class: active_recon
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---

# Miscellaneous High-Risk Network Services

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

## Philosophy

The odd ports are where easy wins and accidental outages live. Legacy services
like AJP, distcc, X11, and R-services can be trivially exploitable, but they are
also fragile and noisy. The workflow is quick triage, benign proof, and explicit
gating before exploitation. Do not run public exploits just because a version
matches; validate exposure safely first.

## Phase 1 — Build the odd-port queue

```bash
awk '/open/{print}' nmap/*.gnmap | tee odd-open-services.txt
nmap -sV -sC -p 8009,3632,6000,512,513,514,3690,2301,264 <target> -oA nmap-misc-highrisk
searchsploit --nmap nmap-misc-highrisk.xml
```

Prioritize:
- known unauthenticated RCE services;
- legacy trust services;
- admin panels with default/weak auth;
- services exposed beyond expected network zones.

## Phase 2 — AJP / Ghostcat triage

AJP on `8009` can expose backend application files when misconfigured. Prove
AJP presence first; do not fetch sensitive files without approval.

```bash
nmap -sV -p 8009 --script ajp-methods,ajp-headers <target>
nmap -p 8009 --script ajp-request <target>
```

Safe proof:
- AJP open and version/banner;
- whether scripts indicate request support;
- one non-sensitive file request only if owner approves.

Route deeper web/container exploitation to web skills and a hard gate.

## Phase 3 — distcc

Exposed distcc can allow command execution. Validate service and stop before RCE
unless the engagement explicitly allows exploit proof.

```bash
nmap -sV -p 3632 --script distcc-cve2004-2687 <target>
nc -vz <target> 3632
```

If a script reports vulnerability, capture output and gate any command execution.
Use only benign commands such as `id`/`hostname` if approved.

## Phase 4 — X11

Unauthenticated X11 can expose screenshots, keystrokes, and command execution
through GUI interaction. This is high-sensitivity.

```bash
nmap -sV -p 6000-6010 <target>
xdpyinfo -display <target>:0 2>&1 | head
xwininfo -root -display <target>:0 2>&1 | head
```

Do not capture screenshots, keylog, inject keystrokes, or open terminals without
explicit approval. Metadata proof is usually enough.

## Phase 5 — R-services: rsh, rlogin, rexec

Legacy trust services often imply host-based trust and plaintext auth.

```bash
nmap -sV -p 512,513,514 <target>
nmap --script rusers,rwho -p 513,514 <target>
```

Avoid login attempts unless provided credentials and source-host trust behavior
are explicitly in scope.

## Phase 6 — HP Insight, Check Point, and legacy admin ports

```bash
nmap -sV -sC -p 2301,2381,264 <target>
curl -k -I https://<target>:2381/
curl -k -I https://<target>:2301/
```

Record product, version, auth posture, TLS, and management exposure. Known-CVE
validation should be read-only unless a hard gate authorizes exploitation.

## Phase 7 — Subversion and exposed repositories

```bash
nmap -sV -p 3690 <target>
svn info svn://<target>/ 2>&1 | head
svn ls svn://<target>/ 2>&1 | head
curl -k -I https://<target>/.svn/entries
```

Do not checkout full repositories by default. Prove access with metadata and one
redacted path listing.

## Phase 8 — VNC edge cases

Most VNC checks belong in `network-ssh-winrm-rdp-vnc`; use this section for odd
legacy configurations discovered during misc triage.

```bash
nmap -sV -p 5900-5905 --script vnc-info,vnc-title <target>
```

Do not interact with live desktops unless explicitly authorized.

## Phase 9 — Exploit gating and evidence

Before exploit execution, document:
- affected host/port/service/version;
- safe proof command and output;
- CVE or misconfiguration reference;
- expected impact;
- rollback/cleanup plan;
- owner approval.

Minimum report evidence is service exposure plus safe proof. Avoid screenshots,
file reads, command execution, or interactive sessions unless approved.

## Phase 10 — Route and defer

Use this skill for quick odd-port triage. Then route:

- AJP-backed web file disclosure → web file inclusion/upload skill plus hard gate.
- distcc command execution → hard gate before benign command proof.
- X11/VNC interaction → remote-admin skill and privacy approval before viewing.
- SVN/Git exposure → DevOps/admin console skill for repository handling.
- R-services or legacy trust → password/lateral movement skills only if approved.

## Phase 11 — Source notes for future maintainers

Primary corpus areas used for this skill are HackTricks `network-services-
pentesting` one-off port notes and the derived network catalog. Keep this skill
as a triage and gating wrapper for uncommon services. If one service becomes
frequent in real engagements, split it into a dedicated skill later.

## MITRE ATT&CK Mapping

| Technique | ID | Notes |
|---|---:|---|
| Network Service Discovery | T1046 | Odd-port and legacy-service triage |
| Exploit Public-Facing Application | T1190 | AJP/distcc/legacy service exploitation risk |
| Remote Services | T1021 | R-services, X11, VNC, SVN |
| Valid Accounts | T1078 | Admin panels and legacy auth, only if approved |
| Screen Capture / Input Capture | T1113/T1056 | X11/VNC risk; do not perform by default |

## Pitfalls

1. **Running `searchsploit` output blindly.** Public exploit matches are leads,
   not authorization.
2. **Treating X11 as harmless.** Metadata checks can become privacy violations if
   you capture screens or keystrokes.
3. **Pulling repository contents.** Listing proves exposure; checkout needs gate.
4. **Ignoring legacy trust boundaries.** R-services may depend on source IP and
   host trust; do not spoof or pivot without approval.
5. **Overlooking zone exposure.** A service may be acceptable internally but a
   finding when exposed to a broader segment.

## OPSEC Notes

Legacy services log inconsistently. Some public NSE checks may attempt protocol
operations that defenders see as exploit probes. Use `-sV` and targeted NSE, not
broad `--script vuln`, unless the engagement allows it. Keep exploit PoCs out of
production until hard-gated.

## Detection Note (Blue Team)

Watch for AJP probes, distcc vulnerability scripts, X11 display queries, R-service
lookups, SVN listing, HP/Check Point management access, odd-port scans, and
`searchsploit`-style PoC signatures. Baseline which legacy services should exist
and alert on exposure outside their intended subnets.
