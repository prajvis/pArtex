---
name: pentest-privesc
description: "Privilege escalation: Linux/Windows privilege escalation — hypothesis-driven signal→action cheat sheet + library deep echelon"
allowed-tools: Read,Grep,Glob,Bash,WebFetch,WebSearch
---

# Privilege Escalation (privilege escalation)

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read this only after the root router selects this directory. Every entry is a check hypothesis to be verified; confirm applicability with current first-hand evidence before executing.

> **Background-first (§8):** enumeration and information gathering SHOULD be dispatched as background lanes. Exploitation steps are serial — see SKILL.md §8 serialization rule.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in privilege escalation across Linux, Windows, and macOS. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: You have a low-privilege foothold (shell / service account / inside a container), and the scope includes privilege escalation depth.

## Domain Decision Intuition

1. Enumerate before exploiting: 90% of privilege escalation comes from misconfigurations (SUID/sudo/service permissions/leftover credentials); kernel exploits are the last resort
2. Windows: tokens/services/scheduled tasks/AlwaysInstallElevated first; UAC bypass needs an interactive session
3. Inside a container, first judge whether escape is possible (mounts, privileges, cgroup release_agent) instead of escalating privileges inside the container

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/privesc/cross-os-lpe-methodology--local-privilege-escalation` (elite, 27/30) — Local privesc Windows/Linux/macOS — DLL hijack, MSI repair, symlink/junction, kernel exploit (io_uring, CLFS), sudo/SUID, Print Spooler, CSR
- `library/privesc/linux-privesc-methodology--privesc-linux` (elite, 25/30) — Use when escalating privileges on a Linux host — SUID/SGID & GTFOBins, sudo LPE (CVE-2025-32462/32463), capabilities & LD_PRELOAD, kernel LP
- `library/privesc/macos-lpe-general--macos-privilege-escalation` (elite, 25/30) — macOS privilege escalation techniques and triage. Use this skill whenever the user mentions macOS privilege escalation, privesc, gaining roo
- `library/privesc/windows-privesc-methodology--privesc-windows` (elite, 25/30) — Use when escalating privileges on a Windows host — SeImpersonate Potato chains (GodPotato/PrintNotifyPotato), service & DLL hijacking, UAC b
- `library/privesc/linux-lpe-playbook--linux-privilege-escalation` (elite, 24/30) — Linux privilege escalation playbook. Use when you have low-privilege shell access and need to escalate to root via SUID/SGID binaries, capab
- `library/privesc/macos-tcc--macos-tcc-bypasses` (elite, 24/30) — macOS TCC (Transparency, Consent, and Control) bypass research and analysis. Use this skill when investigating macOS security mechanisms, pe
- `library/privesc/container-escape--docker-breakout-privilege-escalation` (strong, 23/30) — Docker container escape and privilege escalation techniques. Use this skill whenever the user is inside a Docker container and wants to esca
- `library/privesc/linux-capabilities--linux-capabilities` (strong, 23/30) — Linux capabilities security auditing and privilege escalation guide. Use this skill whenever the user asks about Linux capabilities, capabil
- `library/privesc/linux-kernel-lpe--kernel-exploitation` (strong, 23/30) — Linux kernel exploitation playbook. Use when exploiting kernel vulnerabilities (UAF, OOB, race condition, type confusion) for privilege esca
- `library/privesc/ai-agent-privesc--ai-agent-tool-abuse-and-privilege-escalation` (strong, 22/30) — Test AI agent systems for tool abuse, unauthorized actions, privilege escalation through tool chaining, and safety bypass via agentic workfl
- `library/privesc/macos-ipc-xpc--macos-xpc-authorization` (strong, 22/30) — macOS XPC Authorization Analysis and Exploitation. Use this skill whenever investigating macOS privilege escalation, analyzing XPC helper to
- `library/privesc/macos-sandbox--macos-sandbox-debug-and-bypass` (strong, 22/30) — How to debug, analyze, and bypass macOS sandbox restrictions. Use this skill whenever the user mentions macOS sandbox, app-sandbox entitleme
…55 more: `grep -i <keyword> library/INDEX.tsv | grep privesc.md`
