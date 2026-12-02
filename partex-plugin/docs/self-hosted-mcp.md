# Using partex over a self-hosted MCP

partex is self-hosted. Its tools are served by your own partex gateway over MCP;
this plugin does not bundle an MCP server. The plugin ships the operator **skills**
(the methodology). To act, the agent needs the partex **User MCP** available on the
platform it is running on.

Each tenant has one User MCP endpoint and its own bearer. All tenants share the
URL; the bearer selects the tenant.

## 1. Is the MCP already there?

On Prajvis, the partex User MCP is usually already attached as a remote MCP
integration (one per tenant). If you already see `run_command` and the partex
graph/scope/findings/traffic tools, there is nothing to add — use them with the
skills in this plugin.

## 2. If it is not there, get the endpoint + bearer

Ask whoever runs the partex deployment, or use the partex **Admin MCP**
`create_tenant`, which returns `{ bearer, mcp_url }`. `mcp_url` is the User MCP
(`https://<host>/mcp`); the bearer is `Authorization: Bearer <bearer>`.

## 3. Add it on your platform

Add `https://<host>/mcp` as a **Streamable HTTP** MCP server with header
`Authorization: Bearer <bearer>`.

### Prajvis
Add a remote MCP integration: URL `https://<host>/mcp`, header
`Authorization: Bearer <bearer>`. Attach it to the agent. (Admins create tenants
through the Admin MCP; each tenant is one integration.)

### Claude Code
```
claude mcp add --transport http partex https://<host>/mcp \\
  --header "Authorization: Bearer <bearer>"
```

### Cursor
Settings -> MCP -> Add, or `.cursor/mcp.json`:
```json
{ "mcpServers": { "partex": { "url": "https://<host>/mcp",
  "headers": { "Authorization": "Bearer <bearer>" } } } }
```

### Codex
`~/.codex/config.toml`:
```toml
[mcp_servers.partex]
url = "https://<host>/mcp"
transport = "streamable_http"
[mcp_servers.partex.headers]
Authorization = "Bearer <bearer>"
```

## 4. What you get

Once the User MCP is attached, the agent has `run_command` (sandboxed,
proxy-routed, scope-enforced) plus the partex graph / scope / findings / traffic /
evidence tools. The skills in this plugin (`partex-api-recon`, `partex-scopesentry`)
explain when and how to drive them. `run_command` only executes against in-scope
targets, so set engagement scope first (`add_task_scope`).

## Note: scopesentry is also self-hosted

`partex-scopesentry` is a client for a separate, self-hosted ScopeSentry platform
added as its own remote MCP (`X-API-Key`). It is not part of the partex gateway and
not bundled here. See that skill for setup.
