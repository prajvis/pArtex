---
name: partex-redteam
description: Full kill-chain red-team engine for a partex tenant - hypothesis-driven methodology (router + case ledger + evidence gate) over a 1687-skill library. The single authority on how to execute: skills load with you, their scripts run in the partex sandbox. Authorized security testing only.
---

# partex-redteam

**Authorization / scope: act only on explicitly authorized targets.**

## This skill decides HOW you execute

The library skills and the engine methodology (`engine/REDCAT-SKILL.md`,
`engine/techniques/*.md`) tell you WHAT to do. This skill is the single authority on
HOW. They were written for a local shell, so they say things like run `scripts/x.py`,
use Bash, or `./tool.sh`. For partex every one of those means: run it through the
partex `run_command` MCP tool, inside the tenant sandbox. Never run anything on your
own host, and never look for a script in this plugin - there is no executable code
here, only skill text. The scripts exist only in the sandbox.

## The one rule for running a skill command

Each skill you read lives at a path like `library/<dir>/` or `engine/`. In the sandbox
the same path exists under `/opt/partex/redcat`, with that skill scripts and data next
to it. So to run any command a skill gives you, `cd` into that skill directory in the
sandbox and run the command exactly as written:

`run_command: cd /opt/partex/redcat/library/<dir> && python3 scripts/x.py <args>`

Because you cd into the skill directory, the skill relative paths (`scripts/x.py`,
`./wordlists/...`, data files) resolve unchanged - no rewriting. Install whatever a
script needs in the sandbox first (`apk add`, `pip install`, `go install`, `npm i`);
the tenant has outbound network.

## Work it like a human tester

Every observation is a hypothesis; every hypothesis is proved or disproved with
evidence; a failure sends you back, not forward. Skills are lenses, not boundaries -
an unmapped, evidence-backed finding is first-class, and you never lower a finding
severity because no skill covers it.

1. **Route.**
   `run_command: cd /opt/partex/redcat && python3 engine/scripts/route.py --hint "<task>"`
   It names a PRIMARY technique and library candidates. Read those here in the plugin
   (`engine/techniques/<router>.md`, `library/<dir>/SKILL.md`). On no match (exit 2),
   `run_command: grep <kw> /opt/partex/redcat/library/INDEX.tsv` or read
   `engine/techniques/methodology.md` here. Never force-fit.

2. **Scope.** Set engagement scope with `add_task_scope`. If a target or a web lookup
   (CVE/NVD, writeups, PoC) is out of scope, ask the user in this conversation. After they approve, call `add_task_scope`
   with the exact target, `reason`, their `user_approval`, and `approval_reference`
   pointing to their message. Use `check_scope` to confirm, then retry the original
   command. Do not send the user to a web UI, invent approval, or silently stop.

3. **Open the case.** Keep it on the tenant persistent volume:
   `run_command: mkdir -p /app/data/redcat/<engagement>/case`, write `case/scope.md`
   from the template you read here (`engine/templates/scope.md`), then gate:
   `run_command: cd /opt/partex/redcat && python3 engine/scripts/case_guard.py /app/data/redcat/<engagement>/case`
   If it exits 2, ACT is forbidden - only read/route until scope is valid.

4. **Execute.** Follow the technique and the skills you read here; run every command
   per the rule above (cd into the skill sandbox dir, run as written) through
   `run_command`. Record evidence through the ledger - never edit it by hand:
   `run_command: cd /opt/partex/redcat && python3 engine/scripts/case_ledger.py <cmd> ...`
   pointing at the engagement case dir.

5. **Verify + report.** Gate the final report on observation + reproduction + impact:
   `run_command: cd /opt/partex/redcat && python3 engine/scripts/case_ledger.py verify --report <case>`
   then write it from the template you read here (`engine/templates/`).

## Depth skills

- `partex-api-recon` - deep static + JS + headless-runtime API recon.
- `partex-scopesentry` - breadth ASM via a self-hosted ScopeSentry.

Use them as techniques within this engine.

## Attribution

Engine and library are vendored from RedCat (github.com/aels/redcat). See
`REDCAT-NOTICE.md`, `REDCAT-LICENSE` and `library/upstream-licenses/` in this plugin.
