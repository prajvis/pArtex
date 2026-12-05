---
name: pentest-c2-exfil
description: "C2 and data exfiltration: channel stealth, C2 frameworks, exfiltration — hypothesis-driven quick reference + library deep echelon"
allowed-tools: Read,Grep,Glob,Bash,WebFetch,WebSearch
---

# C2 / Exfiltration (Command and Control & Data Exfiltration)

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read only after the root router selects this directory. Each entry is a check hypothesis to verify; confirm applicability with current first-hand evidence before executing.

> **Background-first (§8):** infrastructure setup and channel testing SHOULD be dispatched as background lanes. Active C2 operations on the same target are serial — coordinate with the OPSEC budget.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in C2 infrastructure and covert data exfiltration. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: Need to build/harden a C2 channel, or the scope includes data exfiltration validation.

## Domain Decision Intuition

1. Blend the channel into normal traffic: DoH/CDN fronting/legitimate SaaS over raw TCP callbacks
2. Exfil: calculate the bandwidth/volume budget first; slow small chunks beat large packages that trigger DLP
3. Separate the C2 infrastructure from the landing machines; validate the kill switch and cleanup path for each channel

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/c2/cobalt-strike-operations--cobalt-strike` (elite, 26/30) — Cobalt Strike 操作方法论。当需要使用 CS 进行团队协作渗透测试、配置 Listener/Payload、管理 Beacon 会话、执行后渗透操作（提权/横向移动/凭据窃取）或编写 Aggressor 自动化脚本时使用。覆盖 TeamServer 部署、Listen
- `library/c2/c2-opsec-hygiene--c2-hygiene` (strong, 23/30) — Command-and-Control infrastructure hygiene for red teams — redirector architecture (HTTP/HTTPS/DNS), traffic shaping (sleep/jitter/staging),
- `library/c2/c2-beacon-config-analysis--c2-beacon-analysis` (strong, 22/30) — C2 Beacon 配置提取与分析。当捕获到 Cobalt Strike/Sliver/Havoc 等 C2 框架的 Beacon 样本、内存 dump、或网络流量时使用。提取 C2 地址、通信协议、Malleable Profile、Watermark 等关键情报。红队视角：了
- `library/c2/c2-redirector-infrastructure--building-c2-redirector-infrastructure` (strong, 22/30) — Build dumb-pipe and traffic-filtering C2 redirectors with nginx (proxy_pass) and Apache (mod_rewrite), deriving filter rules from a Malleabl
- `library/c2/c2-framework-selection--c2-frameworks` (strong, 21/30) — Command-and-control (C2) frameworks for red-team and post-exploitation. Covers Sliver (Go implants, mTLS/WG/HTTP, sessions, beacons), Havoc 
- `library/c2/havoc-c2--operating-havoc-c2` (strong, 21/30) — Deploy a Havoc C2 team server with Yaotl malleable profiles, generate evasive Demon agents using indirect syscalls and sleep obfuscation, an
- `library/c2/malleable-c2-profile-authoring--cobalt-strike-malleable-c2` (strong, 21/30) — Construct and deploy advanced Malleable C2 profiles in Cobalt Strike to deeply obfuscate Command and Control traffic. Use this skill to camo
- `library/c2/sliver-c2--operating-sliver-c2` (strong, 21/30) — Stand up a Sliver C2 server and mTLS listeners, generate cross-platform implants and beacons, and run post-exploitation, pivoting, and BOF/.
- `library/exfiltration/dns-exfil-detection--analyzing-dns-logs-for-exfiltration` (strong, 21/30) — Analyzes DNS query logs to detect data exfiltration via DNS tunneling, DGA domain communication, and covert C2 channels using entropy analys
- `library/c2/adaptixc2-plugin-dev--adaptixc2-dev` (strong, 20/30) — Auth/lab dev: AdaptixC2 extenders; agents, listeners, services, AxScript UI, configs, protocols, templates, build/validation workflows.
- `library/exfiltration/ai-rag-exfil--rag-poisoning-and-data-exfiltration` (strong, 20/30) — Test Retrieval-Augmented Generation (RAG) systems for data poisoning, prompt injection via retrieved documents, and data exfiltration throug
- `library/exfiltration/multi-channel-exfil-methodology--offensive-exfiltration` (strong, 20/30) — Data staging and exfiltration techniques for authorized red team and pentest engagements. Covers HTTP(S) upload/download, base64/certutil tr
…16 more: `grep -i <keyword> library/INDEX.tsv | grep c2-exfil.md`
