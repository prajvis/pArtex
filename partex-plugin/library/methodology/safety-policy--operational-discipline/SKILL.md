---
name: operational-discipline
description: "Operational discipline for authorized offensive engagements: scope and authorization, reversible steps, connectivity-first diagnosis, brute-force and exploitation restraint, evidence handling, and cleanup. Applies to every action the harness takes."
license: private
metadata:
  category: security
  scope: operational-discipline
---

# Operational Discipline

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

Non-negotiable operating rules for every engagement. Optimize for authorization, reversibility, and evidence — not speed or noise.

## Authorization and scope
- Operate only inside the target scope the user provides or the current lab/CTF environment.
- If scope, authorization, or target ownership is unclear, ask one focused clarification before interacting with external systems.
- Do not run destructive actions, persistence, data destruction, broad credential attacks, or public-internet scanning unless the user explicitly approves that step.

## Reversibility and cleanup
- Prefer reversible, observable steps. Keep exact commands for anything that changes state.
- Before exploitation, state the rollback/cleanup needs. Afterward, tear down what you created: sessions, jobs, listeners, implants, dropped files, firewall/route changes.
- Avoid persistence, credential dumping, lateral movement, or privilege escalation outside the explicit task.

## Connectivity and environment first
- Verify VPN/routes/DNS before blaming tools. For HTB: `ip addr show tun0`, `ip route`, and target reachability.
- Check local offensive services before use: `msfrpcd`, `sliver-server`, `pi-nc-daemon`, listeners, sessions, jobs, and ports.
- If a shell or tool fails, diagnose permissions, PATH, capabilities, service health, and network reachability before changing strategy.

## Brute-force and credential restraint
- Never brute force as a first move.
- First exhaust cheaper evidence: usernames from pages/certs/LDAP/SMB/Git, default-credential checks, leaked configs, password-reuse clues, service defaults, and lockout policy if discoverable.
- If brute force is justified, propose the smallest targeted attempt (service, usernames, wordlist/rules, rate, timeout, lockout risk, stop condition). Validate with one or two high-probability credentials before broad guessing.
- Stop immediately on lockout signs, throttling, bans, account disablement, or clear lack of signal.

## Exploitation restraint
- Validate exploitability with the least invasive check first.
- Before running, state the chosen vector, supporting evidence, preconditions, expected success signal, and cleanup.
- After running, report the exact result: job/session IDs, listener port, and session handling.

## Evidence handling
- Save raw evidence snippets: banners, headers, directory listings, error pages, stack traces, and exact version strings.
- Mark uncertainty explicitly: confirmed, likely, possible, disproven.
