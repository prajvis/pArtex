# partex operator plugin (for Prajvis / the driving agent)

This plugin ships the real operator **skills** that the brain (a Prajvis agent,
Claude Code, Codex, etc.) loads to drive a partex tenant over MCP. The skills are
vendored unchanged from the ARTEX project (`RuoJi6/ARTEX`, AGPL-3.0) — they are the
actual methodology, not a rewrite:

- `skills/partex-api-recon/` — API reconnaissance for partex (static + JS + headless-browser runtime harvesting). Scripts baked in the sandbox at /opt/partex/skills/api-recon-scripts/, run via run_command.
- `skills/partex-scopesentry/` — client for a self-hosted ScopeSentry ASM platform (breadth recon: subdomains/ports/services). Not bundled; the skill guides deploying ScopeSentry and adding its MCP (X-API-Key).

## Using it

1. Connect the tenant’s **User MCP** as a remote MCP integration: URL `https://<host>/mcp`,
   header `Authorization: Bearer <tenant-bearer>` (from the Admin MCP `create_tenant`).
2. Load this plugin so the skills above are available to the agent. The agent then
   drives the partex tools (run_command, the graph/scope/findings/traffic tools) using
   these skills as the methodology.

**Execution rule (non-negotiable):** the agent executes **every** command through partex's own `run_command` MCP tool, inside the tenant sandbox. It must **never** run commands on its local Prajvis sandbox, its own shell / `run_terminal_command`, or the host device. Only `run_command` routes traffic through the recording proxy and enforces the tenant's scope and egress jail; anything run locally bypasses all of it, captures no evidence, and is out-of-band and invalid.

The partex platform enforces per-tenant isolation, scope, egress, and the execution
sandbox; the skills carry the operating methodology. Nothing here is modified from
upstream ARTEX except this README.

## Where the scripts run

The skills above describe the methodology. Their executable scripts are **not**
shipped in this plugin — they are baked into the tenant **sandbox image** at
`/opt/partex/skills/` (with their deps: system chromium, puppeteer-core, python
`requests`/`bs4`, jq). The driving agent invokes them with the **`run_command`**
MCP tool, e.g. `run_command: python3 /opt/partex/skills/api-recon-scripts/harvest_static.py <url> <outdir>`
or `node /opt/partex/skills/api-recon-scripts/runtime_harvest.js <cfg>`. `run_command`
executes in the sandbox and routes all HTTP(S) — including the headless browser,
which reads `HTTP_PROXY` and injects `--proxy-server` itself — through the recording
proxy, so everything is captured. Build-time: see the “partex: skill runtime” layer
in the root `Dockerfile` and the scripts under `sandbox/skills/`.
