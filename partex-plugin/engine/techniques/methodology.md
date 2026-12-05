---
name: pentest-methodology
description: "Methodology and workflow fallback: general process, CTF, playbooks — hypothesis-driven cheat sheet + library deep echelon"
allowed-tools: Read,Grep,Glob,Bash,WebFetch,WebSearch
---

# Methodology (methodology / fallback route)

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read this only after the root router selects this directory. Every entry is a check hypothesis to be verified; confirm applicability with current first-hand evidence before executing.

> **Background-first (§8):** every probe, scan, or tool run below SHOULD be dispatched as a background lane unless trivially short. See SKILL.md §8 for the briefing template and lane contract.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in penetration testing methodology and workflow orchestration. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: route.py matched no domain route, or the task is general workflow / methodology / CTF orchestration.

## Domain Decision Intuition

1. This file is the fallback: first confirm route.py really matched nothing, then search here; once a domain route matches, you MUST switch back to the matching technique
2. Methodology skills provide the process skeleton; concrete technical actions MUST go back to the domain router + library
3. If tasks keep landing on this fallback → the routing table has a gap; check library/GAPS.tsv and propose a new skill

---

## When the target looks like nothing in the library (bespoke systems)

Skill-independent hypothesis generators. Use them on custom corporate systems; they need no prior pattern.

1. **Roles × Objects × Actions matrix.** List roles, objects, and actions observed in the product. Every cell "can role A do action X on object B?" is a hypothesis. This is how BOLA/IDOR and business-logic flaws are found.
2. **Target invariants.** Write what the application believes: "balance is never negative", "an order cannot be delivered unpaid", "a token is bound to its session". Then try to violate each invariant.
3. **Seams and trust boundaries.** Map where components meet: SSO, file imports, webhooks, queues, format converters, legacy protocols. Parser and semantics differentials live at seams.
4. **Five-whys on anomalies.** Every unexpected response (timing, status, length, header) MUST spawn a hypothesis before you continue the main path. An anomaly is a signal, not noise.
5. **Oracle-first.** Before any payload, write down: "what will I see if vulnerable, and what if not?" Protects blind classes from being missed and weak evidence from being accepted.

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/methodology/ato--account-takeover` (elite, 27/30) — Test account takeover: password reset flaws, session hijacking, identity manipulation, SSO/OAuth binding failures, cross-account linking. AT
- `library/methodology/bug-bounty-workflow--skill.md` (elite, 27/30) — All-round bug bounty skill covering smart contract audits (EVM/Solidity, Move/Aptos, Solana, TRON), web/API security, CI/CD pipeline attacks
- `library/methodology/account-provisioning--account-provisioner` (elite, 26/30) — Register test accounts on target web apps for authenticated testing. Identity gen, registration, email verify via openhunt mail, TOTP/MFA en
- `library/methodology/asm-coding--asm-offensive-patterns` (elite, 26/30) — Auth/lab ASM patterns; x86-64/ARM64, syscalls, SSN resolution, stack traces, PEB/IAT-free lookup, PIC data access, ETW/AMSI telemetry, BOF/l
- `library/methodology/corporate-osint-diligence--x-ray-a-company` (elite, 26/30) — Corporate due-diligence workflow — resolve a brand or website to its registered legal entity, map group structure and beneficial ownership, 
- `library/methodology/engagement-workflow--cmd-autopilot` (elite, 26/30) — Autonomous hunt orchestrator. INSATIABLE in --autonomous mode: enforces an EXHAUSTION CONTRACT (26 canonical hunter classes, surface probe A
- `library/methodology/jwt--json-web-token` (elite, 26/30) — Test JWT: alg:none bypass, weak secret forgery, algorithm confusion, header injection (jku/jwk/kid/x5c), ECDSA attacks, missing verification
- `library/methodology/llm-redteam--aig-agent-redteam` (elite, 26/30) — | 当用户要求 AI/Agent 安全评估、蓝军演习、AI 安全审查、提示词注入测试、MCP/Skill/插件/代码包审计、Agent 工具链滥用测试，或需要生成类似渗透测试报告的 Markdown/HTML 时，必须使用本 skill。本 skill 让 Agent 以授权蓝军
- `library/methodology/mobile-pentest--skill.md` (elite, 26/30) — Comprehensive Android APK security audit with static analysis, dynamic instrumentation, source-to-sink tracing, IPC/component abuse analysis
- `library/methodology/post-exploitation--post-exploit-linux` (elite, 26/30) — Linux 后渗透全流程：信息收集→提权→凭据收集→横向准备。当通过 RCE/webshell/SSH 获取到 Linux shell 后使用。提权覆盖 sudo 滥用、SUID/SGID、Capabilities、Cron 劫持、PATH 劫持、Docker/LXD 组、NFS
- `library/methodology/wechat-miniprogram-audit--miniprogram-audit` (elite, 26/30) — 微信小程序专项审计 — 源码获取、isNeedLogin扫描、凭证提取、平台认证模型识别、动态验证、内嵌SQLi全量测试
- `library/methodology/windows-internals-dev--windows-internals-dev` (elite, 26/30) — Auth/lab dev: Windows internals; PEB/TEB, PE/COFF, syscalls, unwinding, memory/heap, tokens, kernel objects, ETW/AMSI telemetry.
…675 more: `grep -i <keyword> library/INDEX.tsv | grep methodology.md`
