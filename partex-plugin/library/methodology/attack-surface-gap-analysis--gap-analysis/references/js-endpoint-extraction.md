# JavaScript Endpoint Extraction

## Parsing Application Model

Primary source is javascript-analysis agent's output at:
```
${user_config.workspace}/dossiers/<cluster-slug>/agent-notes/javascript-analysis/application-model.md
```

### API Endpoint → Field Inventory Table

Parse markdown table under `## API Endpoint → Field Inventory` heading:

```markdown
| Endpoint | Method | Fields Sent by UI | UI Pages That Call It |
|----------|--------|-------------------|----------------------|
| PUT /api/v1/profile | PUT | name, email, phone, avatar | /settings/profile |
```

Extract from each row:
- **Method + Path**: Split Endpoint column on first space (`PUT /api/v1/profile` → method=`PUT`, path=`/api/v1/profile`)
- **Fields**: Split Fields column by comma+space to get param names
- **UI Pages**: Which pages trigger this endpoint

### Client-Side Auth Patterns

Parse `## Client-Side Auth Patterns` section:
- **Route guard patterns**: `checks user.role in localStorage` — indicates client-side gating
- **API auth**: `Bearer token from localStorage key auth_token` — auth mechanism
- **Role field values**: `"user", "admin", "moderator"` — known roles

### Intended Unauthenticated Flows

Parse `## Intended Unauthenticated Flows` section:
```
- /onboarding/* — no auth check in route guard, public by design
- /share/:token — token-based access, no session required
```

Intentionally unauthenticated — flag but deprioritize for auth bypass testing.

### Client-Side Gating

Parse `## Client-Side Gating` section:
```
- /admin/* — route guard checks role, but server enforcement unknown
- "Delete Team" button — hidden when role !== "admin"
```

High-value BFLA candidates — UI hides them but server may not enforce.

## Querying Jxscout Directly

When application-model.md is insufficient or doesn't exist, query jxscout match data directly.

> **Authoritative reference:** `jxscout-static-analysis` skill (`${CLAUDE_PLUGIN_ROOT}/skills/jxscout-static-analysis/SKILL.md`) documents complete jxscout CLI interface, all match kinds, and analysis methodology. Load for full command reference.

### Check Available Match Kinds

```bash
jxscout-pro-v2 -c list-match-kinds --json
```

Common endpoint-related match kinds:
- `api_path` — API route declarations (highest confidence)
- `path` — Generic path references (filter for `/api/` prefix)
- `fetch_url` — `fetch()` call targets
- `xhr_url` — XMLHttpRequest targets
- `graphql` — GraphQL query/mutation strings

### Extract Matches

```bash
# API paths — most reliable
jxscout-pro-v2 -c get-matches --match-kind api_path --json

# Generic paths filtered for API
jxscout-pro-v2 -c get-matches --match-kind path --json --value-include "/api/"

# Fetch targets
jxscout-pro-v2 -c get-matches --match-kind fetch_url --json

# XHR targets
jxscout-pro-v2 -c get-matches --match-kind xhr_url --json

# GraphQL operations
jxscout-pro-v2 -c get-matches --match-kind graphql --json
```

### Match Output Format

Each match returns:
```json
{
  "value": "/api/v1/admin/users",
  "source_file": "admin-bundle-abc123.js",
  "line": 1423,
  "context": "fetch('/api/v1/admin/users', { method: 'POST', body: JSON.stringify({...}) })"
}
```

Extract:
- **value**: endpoint path
- **source_file**: which JS file contains this reference
- **context**: surrounding code — may reveal HTTP method and request body fields

### Extracting Method and Fields from Context

When `context` contains fetch/XHR call:

```javascript
// Context: fetch('/api/v1/users', { method: 'POST', body: JSON.stringify({ name, email }) })
// → method: POST, fields: [name, email]

// Context: axios.put('/api/v1/profile', { name, avatar, settings })
// → method: PUT, fields: [name, avatar, settings]

// Context: $.ajax({ url: '/api/v1/payment', type: 'POST', data: { amount, token } })
// → method: POST, fields: [amount, token]
```

Best-effort — minified JS may not preserve readable field names.

## Correlation with Caido

After extracting declared endpoints, compare against Caido HTTP History:

```bash
# Check if a specific path was hit
npx -y tsx ${CLAUDE_PLUGIN_ROOT}/skills/caido-mode/caido-client.ts search 'req.host.eq:"TARGET" AND req.path.eq:"/api/v1/admin/users"' --limit 5

# Check all API traffic for the host
npx -y tsx ${CLAUDE_PLUGIN_ROOT}/skills/caido-mode/caido-client.ts search 'req.host.eq:"TARGET" AND req.path.cont:"/api/"' --limit 500
```

For efficiency, query all Caido traffic once and compare in-memory rather than querying per endpoint.
