# partex plugin

Operator skills for driving a **self-hosted partex** pentest tenant over MCP:
authorization-first, scope-bound API reconnaissance and attack-surface work. Meant
to be used by agents, not typed by people. Install it on Prajvis, Claude Code,
Cursor or Codex.

partex is self-hosted: the tools come from your own partex gateway over MCP, not
from this plugin. This plugin ships the methodology (skills); the MCP is added
separately. See **[docs/self-hosted-mcp.md](docs/self-hosted-mcp.md)** for how to
add the User MCP on your platform if it is not already present.

## Install

Install the `partex-plugin/` directory as a plugin (Prajvis plugins section, or
`.claude-plugin` / `.cursor-plugin` / `.codex-plugin`). It contains only skills and
docs — no binaries, no bundled MCP server.

## Skills

- `skills/partex-api-recon/` — static + JS + headless-runtime API reconnaissance,
  driven through the tenant via `run_command`.
- `skills/partex-scopesentry/` — client for a self-hosted ScopeSentry attack-surface
  platform added as its own remote MCP (breadth recon). Not bundled.

## Requirements

- A running partex deployment (gateway + a tenant) reachable over HTTPS.
- The tenant User MCP added on your platform (see the doc above).

Licensing: AGPL-3.0 (partex is AGPL-3.0).
