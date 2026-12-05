---
name: 01-pre-engagement
description: Legal, scoping, and rules-of-engagement setup for an authorized penetration test — SOW/ROE/NDA/authorization, target validation (BGP/ASN), third-party boundaries, communication and emergency protocols. Use before any testing begins to establish and verify boundaries.
---

# Phase 01 — Pre-Engagement

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Imported from the user's Pentest Execution Framework (01_Pre_Engagement).

> Authorized, in-scope engagements only — verify the target is within the loaded engagement's scope/ROE before use. Runnable examples use placeholder targets, not real third parties.

No packets until the paperwork is signed. This phase defines the boundaries every later phase must respect.

## Workflow
1. **Scoping call** — business objectives, compliance drivers (PCI-DSS, HIPAA), exact assets in scope.
2. **Threat modeling** — identify the "crown jewels" and attacker perspective (black-box external vs. assumed-breach internal).
3. **Draft SOW & ROE** — formalize scope, time/cost, testing windows, forbidden tactics.
4. **Legal review & sign-off** — NDA + MSA executed; Authorization to Test signed by an exec with authority.
5. **Kickoff** — verify creds, whitelist testing IPs, send kickoff email, confirm emergency channels.

## Required documents
- **NDA** — signed first; protects client data + your methodology.
- **MSA** — overarching contract (payment, liability).
- **SOW** — this engagement's price, timeline, deliverables, high-level scope.
- **ROE** — the technical rulebook: authorized IPs/domains, testing hours, restricted techniques (DoS, social engineering), PII/PHI handling.
- **Authorization to Test** — C-level-signed "get-out-of-jail-free" card. Keep it on hand throughout.
- **AUP** — align testing with client/hosting-provider acceptable-use policies.

## Scope validation
```bash
# Confirm netblocks belong to the target ASN — never trust an asset list blindly
whois -h whois.radb.net -- '-i origin AS<N>' | grep -Eo "([0-9.]+){4}/[0-9]+" | uniq
# Custom validator ensures IPs/CIDRs/domains match expected formats before scanners run
cd tools && python3 validate_data.py
```
Cross-check ownership at `bgp.he.net`. **Coordinate with cloud providers** (AWS/Azure/GCP) before crossing third-party boundaries — confirm tenant ownership and provider pentest rules.

## Ground rules to lock down
- **Attack vectors:** confirm whether social engineering, USB drops, and physical are in/out of scope.
- **Destructive testing:** default DoS/stress testing to **NO** unless explicitly scoped and signed.
- **Timing & shunning:** exact start/stop times + time zones; whether the blue team may actively block you or testing IPs are whitelisted.
- **Emergency protocols:** if you find a critical zero-day **or evidence of a real active breach, halt and notify the client immediately** — do not wait for the report.
- **Status updates:** agree cadence/format (e.g. daily EOD summary email).

## References
PTES pre-engagement guidelines; SANS security-policy templates; TCM Security sample report.
