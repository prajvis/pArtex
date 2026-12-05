---
name: pentest-reporting
description: "Reporting and delivery: finding/engagement reports, writeups — hypothesis-driven cheat sheet + library deep echelon"
allowed-tools: Read,Grep,Glob,Bash,WebFetch,WebSearch
---

# Reporting (reporting and delivery)

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read this only after the root router selects this directory. Every entry is a check hypothesis to be verified; confirm applicability with current first-hand evidence before executing.

> **Inline by design:** reporting runs in the root thread — it requires ledger access and template rendering.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in penetration testing reporting and evidence documentation. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: Entering the REPORT state, or you need to produce a finding/writeup/executive summary.

## Domain Decision Intuition

1. Every finding must pass the three-role closed loop of verify --report (observation/reproduction/impact)
2. The executive summary goes to management (business impact + risk ranking), the technical appendix goes to engineering (reproduction steps + fix recommendations) — keep the two separate
3. Redaction MUST be completed before delivery; cite evidence by artifact hashes in the ledger, do not copy raw sensitive data

---

## Independent verification protocol (per Confirmed claim, before REPORT)

Default outcome: not proven. For each claim:
1. **Name the benign twin.** State the cheapest benign explanation for the same observation. Evidence must distinguish mechanism from twin; a 200 or an echo of your own input proves nothing by itself.
2. **Run a differential control** (mandatory for inferential/blind classes): pair the malicious case with a control that MUST behave differently; compare status, body, AND latency. Identical where they should diverge → demote.
3. **Observe the effect, not a proxy.** For blind/OOB classes the effect is an interaction on infrastructure you control, with a unique token.
4. **Verdicts:** SURVIVES (reproduced or sound pre-existing capture) / DEMOTE (no effect, twin not excluded) / REVISE (mechanism proven, severity corrected). Never demote solely for missing egress if a valid capture exists; never demote for lacking a skill/ATT&CK mapping.

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/reporting/bb-report-writing--report-writing` (elite, 26/30) — Bug bounty report writing for H1/Bugcrowd/Intigriti/Immunefi — report templates, human tone guidelines, impact-first writing, CVSS 3.1 scori
- `library/reporting/finding-triage-validation--bug-triage-methodology` (elite, 26/30) — Decision framework for vuln identification + triage. Kills false positives, hallucinated findings, inflated severity via PROBE → CONFIRM → E
- `library/reporting/engagement-reporting--redteam-report-template` (elite, 25/30) — Client-facing red-team deliverable format — codifies the Subject / Observations / Description / Impact / Recommendation / PoC structure used
- `library/reporting/platform-report-tactics--bugcrowd-reporting` (elite, 25/30) — Bugcrowd-specific reporting tactics complementing report-writing: VRT category search-and-fallback strategy when no exact match exists, manu
- `library/reporting/vuln-prioritization-scoring--cve-triage` (elite, 25/30) — Triage dependency vulnerabilities against CISA KEV, EPSS, reachability and compensating controls — turn a raw Dependabot/Snyk/osv-scanner du
- `library/reporting/evidence-hygiene-ai-guardrails--evidence-hygiene` (elite, 24/30) — Evidence-capture and PoC-redaction discipline for bug-bounty submissions: cookie redaction protocol (which fields to mask, Preview annotatio
- `library/reporting/report-generation--web-report` (strong, 23/30) — Web penetration testing report generation skill. Activate when the user wants to write, generate, or finalize a report for a web pentest or 
- `library/reporting/osint-report-writing--write-the-intel-brief` (strong, 22/30) — Turn OSINT findings into a defensible intelligence product — BLUF key judgements, standardised estimative probability language, per-claim so
- `library/reporting/redteam-findings-docs--reporting` (strong, 21/30) — Post-exploitation finding documentation — credential access, privilege escalation, lateral movement reports, detection gap analysis, attack 
- `library/reporting/report-generation-tooling--transilience-report-style` (strong, 18/30) — Generate a Transilience-branded PDF report (pentest, vuln assessment, compliance, threat intel) from a single findings JSON using the bundle
- `library/reporting/threat-intel-reporting--building-attack-pattern-library-from-cti-reports` (strong, 18/30) — Parse cyber threat intelligence reports (Mandiant, CrowdStrike, Talos, Microsoft) with stix2, mitreattack-python, and spaCy to extract adver
- `library/reporting/ctf-writeup--writeup-ctf` (usable, 17/30) — Lab/CTF: reproducible writeups; solved notes, command logs, artifacts, proof output, solver scripts, final reports, evidence checks.
…3 more: `grep -i <keyword> library/INDEX.tsv | grep reporting.md`
