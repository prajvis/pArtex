---
name: partex-redteam
description: Full kill-chain red-team engine for a partex tenant — hypothesis-driven methodology (router + case ledger + evidence gate) over a 1687-skill library, executed through the partex MCP sandbox. Authorized security testing only.
---

# partex-redteam

**Authorization / scope: act only on explicitly authorized targets.**

## Execution surface: partex

Every command, scan, tool run and HTTP request goes through the partex `run_command`
MCP tool — the hardened tenant sandbox (recording proxy, scope, egress). Do not run
target actions on your local host. Install whatever a skill needs inside the sandbox
(`apk add`, `pip install`, `go install`); the tenant has outbound network.

## Engine (methodology)

This plugin ships a red-team engine under `../../engine/` and a 1687-skill library
under `../../library/`. Work it like a human tester: every observation is a
hypothesis, every hypothesis is proved or disproved with evidence, a failure sends
you back, not forward.

1. **Route.** `python3 engine/scripts/route.py --hint "<task>"` picks the technique
   file. On no match, grep `library/INDEX.tsv` or read `engine/techniques/methodology.md`.
   (Routing reads plugin files locally; it does not touch the target.)
2. **Scope.** Set engagement scope with `add_task_scope`. If a target or a web lookup
   (CVE/NVD, writeups, PoC) is out of scope, call `request_scope` and continue once it
   is approved — never silently stop or lower a finding because scope is tight.
3. **Execute.** Follow the selected `engine/techniques/*.md`; run every target action
   through `run_command`. Read one library skill only when the router names it.
4. **Evidence + report.** Record findings with `report_finding`; gate the final report
   on observation + reproduction + impact
   (`python3 engine/scripts/case_ledger.py verify --report`); output with
   `engine/templates/`.

## Depth skills

- `partex-api-recon` — deep static + JS + headless-runtime API recon.
- `partex-scopesentry` — breadth ASM via a self-hosted ScopeSentry.

Use them as techniques within this engine.

## Attribution

Engine and library are vendored from RedCat (github.com/aels/redcat). See
`../../REDCAT-NOTICE.md` and `../../library/upstream-licenses/` for upstream licenses.
