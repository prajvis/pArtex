# Finding Handoff Overview

## Purpose

Finding handoff bridges automated vulnerability discovery and human validation. When specialist subagent returns `POTENTIAL_FINDING`, `bug-triage` agent independently verifies. Only after `TRUE_POSITIVE` does `report-writer` invoke this skill to produce the handoff file.

| Aspect | Finding Handoff | Bug Report |
|--------|----------------|------------|
| **Audience** | Internal pentester | External triager / program |
| **Purpose** | Rapid validation | Platform submission |
| **Length** | Minimal — only what proves bug | Calibrated to complexity |
| **Output** | Local file + Caido collection | Platform submission |

## Finding File Format

```
# [Bug Class] in [Location] allows [Attacker] to [Impact against Victim]

Severity: P[1-4]
Target: [host]
Date: [date]
Caido Collection: [name, if applicable]

## Preconditions      — attacker auth/position, victim role/interaction, environment state
## Description        — 2-3 sentences using attacker-victim framing, no passive voice
## Impact             — what attacker gains from victim, demonstrated not theoretical
## Reproduction Steps — numbered attacker actions, concrete, from scratch
## Proof of Concept   — demonstrates exploitation impact, not just bug existence
## Evidence           — minimal request/response excerpts proving attacker's gain
## Recommended Validation — checklist for human tester
```

### File Naming and Directory

```
${user_config.workspace}/findings/pending-validation/
├── P2-FINDING-20260321-idor-user-profile.md
├── P1-FINDING-20260321-sqli-search-endpoint.md
```

- **Directory:** `${user_config.workspace}/findings/pending-validation/`
- **Filename:** `P<severity>-FINDING-<YYYYMMDD>-<slug>.md`
- Slug: lowercase-hyphenated (e.g., `idor-user-profile`, `sqli-search-endpoint`)

**Dedup by fingerprint — one vuln, one file.** Before writing, look up the fingerprint (`finding_registry.py lookup`, then a `Fingerprint:` grep across `pending-validation/` + `confirmed/`). If a file already exists for it, UPDATE that file in place (merge new evidence; on a higher severity, update the `**Severity**` field and `mv` the `P<sev>-` prefix). NEVER write a second `FINDING-*.md` for the same fingerprint — duplicates waste tokens and split evidence.

**Real evidence only.** Every finding (and every downstream submission report) MUST contain real, exact, reproductive evidence — real URLs, params, payloads, Caido request/response IDs, real response excerpts. No template placeholders, no `TODO`/`FIXME`, no invented hosts/IDs, nothing fabricated. The `evidence-integrity-guard` PreToolUse hook rejects placeholder/template writes under `findings/` and `reports/`.

**Submissions are operator-gated.** A `reports/submissions/REPORT-*.md` is written ONLY after the operator moves the finding to `findings/confirmed/` (Hard Stop #16). Handoff produces only the pending FINDING file + Discord — never a submission report.

## Caido Collection Conventions

Collections handled by **caido-replay** skill — single source of truth. Do NOT create manually; invoke caido-replay skill.

### Collection Naming

`[<status>] [<severity>] <Bug Class> — <host> <endpoint>`

Status first (alphabetic grouping by lifecycle state):
- `[IP]` — In Progress
- `[FP]` — False Positive
- `[PV]` — Pending Validation (default)
- `[TP]` — True Positive

Examples:
- `[PV] [P2] IDOR — api.target.com /api/users/:id`
- `[TP] [P1] Auth Bypass — target.com /admin/dashboard`

### Session Naming

```
01 - Baseline authenticated request
02 - Modified user ID parameter
03 - Unauthorized data returned
```

Replay top-to-bottom reproduces full chain. Every session MUST have completed request+response pair (via `replay` + `move-session`).

### When Collections Are Not Created

- Non-web vulnerabilities (binary, infrastructure, local)
- No HTTP evidence in Caido
- Single-request PoCs fully covered by reproduction steps

## How Testers Use Handoff

1. Read finding file — understand what was found
2. Check severity — does P-level match evidence?
3. Open Caido collection — replay sessions in order
4. Follow reproduction steps — validate from scratch
5. Work through validation checklist
6. Decision: if validated → escalate to `bug-report-writing`; if not → document why and close

## Pipeline Position

```
[Detection] → [Specialist Testing] → [POTENTIAL_FINDING] → [bug-triage (independent)] → [TRUE_POSITIVE] → [finding-handoff] → [caido-replay] → Human Review → [bug-report-writing]
```
