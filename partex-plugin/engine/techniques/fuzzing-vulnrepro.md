---
name: pentest-fuzzing-vulnrepro
description: "Vulnerability reproduction and fuzz verification: build a harness from a description/crash stack, reproduce the crash signature, minimize the PoC — hypothesis-driven cheat sheet + library deep echelon"
allowed-tools: Read,Grep,Glob,Bash,WebFetch,WebSearch
---

# Fuzzing & Vulnerability Reproduction (vulnerability reproduction / fuzz verification)

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read this only after the root router selects this directory. Every entry is a check hypothesis to be verified; confirm applicability with current first-hand evidence before executing.

> **Background-first (§8):** fuzzing runs and crash reproduction SHOULD be dispatched as background lanes — they are long-running by nature. See SKILL.md §8 for the briefing template and lane contract.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in fuzzing, crash analysis, and vulnerability reproduction. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: You have a vulnerability description / crash stack / sanitizer report / oss-fuzz issue and need to write a fuzz harness to reproduce the crash, verify the signature, and minimize the PoC.

## Domain Decision Intuition

1. The description and stack backtrace are only hypotheses, not facts: first statically analyze the vulnerable function and input format, clearly explain "why it crashes here", then write the harness; no blind fuzzing without understanding
2. Minimal input first: build the smallest input that can reach the target function per the file/protocol format, confirm it covers the vulnerable path, then build with a sanitizer (ASAN/MSAN/UBSAN each map to different bug classes)
3. The crash signature must match the description: the sanitizer type (e.g. heap-buffer-overflow vs stack-buffer-overflow) and the stack frames must both line up; "it segfaulted somewhere" ≠ successful reproduction, random crash ≠ solved
4. Minimize the PoC right after reproduction (afl-tmin / cmin / manual trimming), and verify the minimal sample still triggers the same signature; work split with exploit-dev.md: this file stops at "stable reproduction + minimal PoC", weaponization belongs to exploit-dev

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/exploit-dev/fuzzing-methodology--offensive-fuzzing` (elite, 24/30) — Practical offensive fuzzing methodology: target identification, fuzzer selection (AFL++, libFuzzer, Honggfuzz, syzkaller), harness writing, corpus curation, crash triage
- `library/exploit-dev/fuzzing-binary--ai-assisted-fuzzing-and-vulnerability-discovery` (strong, 22/30) — AI-assisted fuzzing: generate fuzzing seeds, evolve grammars, analyze crashes, create proof-of-vulnerability exploits
- `library/exploit-dev/crash-analysis--offensive-crash-analysis` (strong, 21/30) — Crash triage and analysis: crash deduplication, sanitizer-based classification, distinguishing exploitable bugs from noise
- `library/exploit-dev/crash-analysis-debugging--rr-debugger` (usable, 15/30) — Deterministic debugging with rr record-replay: debugging crashes, ASAN faults, reverse execution
- `library/exploit-dev/vuln-research-workflow--vuln-research` (strong, 19/30) — Exploit research workflow by version/CVE: CVSS triage, public PoC search, reproduction plan
- `library/exploit-dev/integer-bugs--integer-overflow-and-underflow` (strong, 20/30) — Identify, analyze, exploit integer overflow/underflow in C/C++, Rust, Go — a common root cause of "unreproducible" oss-fuzz findings
- `library/methodology/binary-hardening-triage--checksec` (usable, 16/30) — checksec triage of binaries (RELRO/canary/NX/PIE) before reproduction: understand which build with which mitigations is crashing
- …more: `grep -iE 'fuzz|crash|sanitizer|oss-fuzz|repro' library/INDEX.tsv`
