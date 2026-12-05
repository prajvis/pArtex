# critical-thinking — Overview

Application Model framework: build target's intended-behavior model BEFORE exploitation. Loaded by every security testing specialist per C6 directive in director brief (`specialist-brief-template.md:66`).

## Methodology

Three tiers. Every specialist produces Tier 1 + Tier 3. Access-control / auth-credential / auth-federation / business-logic specialists also produce Tier 2.

- **Tier 1 — Target Purpose**: app type, value, user roles, org context, sensitive data, key workflows. Extended thinking on what app does. Evidence sources: director brief, intelligence-analyst Application Model, Caido HTTP history, tech fingerprint, program scope.
- **Tier 2 — Intended Permission Model** (role-permission matrix / auth flow / federation trust / workflow state machine). What SHOULD be true before testing what IS.
- **Tier 3 — Deviation Hypotheses**: enumerate breakpoints from Tier 1+2. Permission boundary violations, trust assumption failures, state machine violations, technology-specific weaknesses, missing controls. Prioritize by impact × likelihood × evidence.

Lightweight version exists for non-auth specialists — single Application Model block + deviation table. Full spec in parent `SKILL.md`.

## When to Invoke

- **Always** — specialists load this skill at startup per C6 directive. Always.
- **Before Phase 1** of specialist methodology — Phase 0 = build Application Model.
- **After exploitation** — feedback loop: mark each H1..Hn CONFIRMED / DENIED / UNTESTED, capture new deviations, update model.

Specialist briefs from `hunt-director` always include C6 directive pointing here. Skill loaded via `Read ${CLAUDE_PLUGIN_ROOT}/skills/critical-thinking/SKILL.md` from specialist context (subagents do not auto-load skills).

## Diff vs council-thinking

`critical-thinking` and `council-thinking` solve different problems — no overlap.

| Axis | `critical-thinking` | `council-thinking` |
|---|---|---|
| Purpose | Per-target Application Model + deviation hypotheses | Multi-mode router for analytical/creative thinking |
| When | Phase 0 of every specialist, every dispatch | Strategic moments — campaign reassessment, plateau, no-findings, broad reasoning |
| Caller | Specialist subagent (auto via C6) | Operator or director at decision points |
| Output | Tier 1/2/3 markdown sections per target | Sub-skill dispatch (FirstPrinciples / PentestCouncil / Science / BeCreative / etc.) |
| Frequency | Every specialist dispatch | Rare — invoked on demand by request pattern |
| Granularity | Single-target reasoning | Cross-cutting strategic reasoning |

**Rule of thumb**: if specialist starts work on a target, `critical-thinking` runs first. If director or operator wants to break plateau / reassess / brainstorm / debate, `council-thinking` routes to the right sub-skill.

## Output Conventions

- Application Model writes to `${user_config.workspace}/dossiers/<cluster-slug>/agent-notes/<agent-name>/application-model.md` (the `<cluster-slug>` is the Target Dossier Folder from your dispatch brief) for director Phase 5 merge into Known Non-Findings registry.
- Feedback-loop section appended after exploitation: every Hn row gets result + evidence ID.
- Untested surface entries flagged for future specialist dispatch in same Application Model file.

## Loading Path

Canonical absolute path inside OpenHunt runtime: `${CLAUDE_PLUGIN_ROOT}/skills/critical-thinking/SKILL.md`. Specialist briefs reference this path verbatim — never relative `docs/...` (CI guard `scripts/validate-runtime-paths.py` blocks bare-relative).

## Related

- Parent `SKILL.md` (tier templates, hypothesis-generation guidelines, feedback-loop schema)
- `agents/hunt-director/docs/specialist-brief-template.md` (C6 directive insertion point)
- `agents/hunt-director/docs/anti-assumption-rules.md` (Rule 3 assumption-log block)
- `skills/council-thinking/` (strategic-thinking router — distinct purpose)
