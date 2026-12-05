# partex plugin

A full kill-chain red-team framework for a **self-hosted partex** tenant. It pairs a
hypothesis-driven engine (router + case ledger + evidence gate) and a 1687-skill
library with partex's hardened MCP sandbox: the methodology routes and reasons, and
every target action runs through the partex `run_command` tool (recording proxy,
scope, egress). ARTEX chassis + RedCat breadth.

partex is self-hosted: the tools come from your own partex gateway over MCP, not from
this plugin. See **[docs/self-hosted-mcp.md](docs/self-hosted-mcp.md)** for adding the
User MCP on your platform.

## Layout

- `skills/partex-redteam/` — entry skill: drives the engine through partex `run_command`.
- `skills/partex-api-recon/` — deep static + JS + headless-runtime API recon.
- `skills/partex-scopesentry/` — breadth ASM via a self-hosted ScopeSentry.
- `engine/` — router (`scripts/route.py`), case ledger + gates, per-phase
  `techniques/*.md` (recon, web, ad, cloud, privesc, c2, evasion, lateral, reversing,
  exploit-dev) and report `templates/`.
- `library/` — 1687 curated skills across the full kill chain, read one at a time when
  the router names them (`library/INDEX.tsv`).

The methodology (SKILL.md, references, techniques, templates) loads here with the
brain. The executable scripts - engine scripts and each library skill `scripts/`
dir - are baked into the partex tenant sandbox at `/opt/partex/redcat` and run
there through `run_command`; they do not run on the brain host. You read a skill
here and run its scripts in the sandbox (see `skills/partex-redteam/SKILL.md`).

## Attribution / licensing

The engine and library are vendored from **RedCat** (github.com/aels/redcat). RedCat's
integration glue is MIT; each `library/` skill keeps its source repo's license — see
`REDCAT-NOTICE.md`, `REDCAT-LICENSE` and `library/upstream-licenses/`. partex's own
code is AGPL-3.0.

## Requirements

- A running partex deployment (gateway + a tenant) reachable over HTTPS.
- The tenant User MCP added on your platform (see the doc above).
