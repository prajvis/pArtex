# Caido SDK CLI Overview

Full SDK CLI for [Caido](https://caido.io) built on official [`@caido/sdk-client`](https://github.com/caido/sdk-js). Search HTTP history, edit/replay requests, manage scopes/filters/environments, create findings, export curl, control intercept, fuzz — all from terminal.

## HTTPQL Reference

Caido's query language for HTTP history.

**CRITICAL**: String values MUST be quoted. Integer values are NOT quoted.

**CRITICAL**: No `NOT` keyword. Never write `NOT expr`. Use the negated operator variant: `ne` (not equals), `ncont` (not contains), `nlike` (not like), `nregex` (not regex). Wrong: `NOT req.path.cont:"/admin"`. Right: `req.path.ncont:"/admin"`.

### Fields

| Namespace | Field | Type | Description |
|-----------|-------|------|-------------|
| `req` | `ext` | string | File extension (includes `.`) |
| `req` | `host` | string | Hostname |
| `req` | `method` | string | HTTP method (uppercase) |
| `req` | `path` | string | URL path |
| `req` | `query` | string | Query string |
| `req` | `raw` | string | Full raw request |
| `req` | `port` | int | Port number |
| `req` | `len` | int | Request body length |
| `req` | `created_at` | date | Creation timestamp |
| `req` | `tls` | bool | Is HTTPS |
| `resp` | `raw` | string | Full raw response |
| `resp` | `code` | int | Status code |
| `resp` | `len` | int | Response body length |
| `resp` | `roundtrip` | int | Roundtrip time (ms) |
| `row` | `id` | int | Request ID |
| `source` | - | special | `"intercept"`, `"replay"`, `"automate"`, `"workflow"` |
| `preset` | - | special | Filter preset reference |

### Operators

**String:** `eq`, `ne`, `cont`, `ncont`, `like`, `nlike`, `regex`, `nregex`
**Integer:** `eq`, `ne`, `gt`, `gte`, `lt`, `lte`
**Boolean:** `eq`, `ne`
**Logical:** `AND`, `OR`, parentheses for grouping

### Example Queries

```httpql
# POST requests with 200 responses
req.method.eq:"POST" AND resp.code.eq:200

# API requests
req.host.cont:"api" OR req.path.cont:"/api/"

# Standalone string searches both req and resp
"password" OR "secret" OR "api_key"

# Error responses
resp.code.gte:400 AND resp.code.lt:500

# Large responses (potential data exposure)
resp.len.gt:100000

# Slow endpoints
resp.roundtrip.gt:5000

# Auth endpoints by regex
req.path.regex:"/(login|auth|signin|oauth)/"

# Replay/automate traffic only
source:"replay" OR source:"automate"

# Date filtering
req.created_at.gt:"2024-01-01T00:00:00Z"

# Negation (no NOT keyword — use negated operators)
req.path.ncont:"/static" AND req.path.ncont:"/metrics"
req.method.ne:"OPTIONS"
```

## Connection Overrides & Replay-Tab Lookup

`replay` / `send-raw` / `edit` accept connection overrides for virtual-host and upstream-routing tests: `--sni <host>`, `--connect-host <host>`, `--connect-port <port>`, `--connect-tls`, `--connect-no-tls`. Connect to one host while preserving the HTTP request `Host` + SNI of another.

`--raw` accepts a string with `\r\n` escapes (auto-normalized to CRLF bytes), `@file` to read from disk, or `-` for stdin. `send-raw --name` renames the new replay tab; `--collection <id>` files the session under a collection.

Replay-tab lookup commands operate on an existing session by ID or name: `get-session`, `replay-entries` (alias `session-entries`), `edit-session`.

## Evidence Collection (Durable vs Ghost)

Only atomic `replay` produces durable replay entries persisted to Caido's database and visible in the UI. `edit`, `edit-session`, and resending into an already-created session route through `client.replay.send()` on an existing session and produce **ghost entries** — entry IDs returned, but the UI shows "This resource does not exist."

Durable evidence workflow:

```bash
npx -y tsx caido-client.ts replay <request-id> --collection <collection-id>
# or: replay <request-id>  →  move-session <session-id> <collection-id>
npx -y tsx caido-client.ts rename-session <session-id> "01 - baseline 200"
```

`edit` / `edit-session` remain useful for iterative exploitation where persistence is not needed. Always verify the entry renders in the Caido UI, not only via API. See the `caido-replay` skill + `CLAUDE.md` Applied Learning.

## SDK Architecture

Built on `@caido/sdk-client` v0.2.0+:

```
caido-client.ts          # CLI entry — arg parsing + command dispatch
lib/
  client.ts              # SDK Client singleton, SecretsTokenCache, auth config (PAT + cached-token)
  graphql.ts             # gql documents for features not yet in SDK
  output.ts              # Output formatting (truncation, headers-only, raw→curl)
  types.ts               # Shared types (OutputOpts)
  commands/
    requests.ts          # search, recent, get, get-response, export-curl
    replay.ts            # replay, send-raw, edit, replay-tab lookup, sessions, collections, automate, fuzz
    findings.ts          # findings, get-finding, create-finding, update-finding
    management.ts        # scopes, filters, environments, projects, hosted-files, tasks
    intercept.ts         # intercept-status, intercept-enable, intercept-disable
    info.ts              # viewer, plugins, health, setup, auth-status
```

**No raw fetch anywhere** — features not in high-level SDK use `client.graphql.query()`/`client.graphql.mutation()` with typed `gql` documents via urql.

### Command → SDK mapping

| SDK surface | Commands |
|-------------|----------|
| `client.request.list()` / `.get()` | search, recent, get, get-response, export-curl |
| `client.replay.sessions.*` | create-session, replay-sessions, rename-session, move-session, delete-sessions, get-session, replay-entries |
| `client.replay.collections.*` | replay-collections, create-collection, rename-collection, delete-collection |
| `client.replay.send()` | replay, send-raw, edit, edit-session |
| `client.finding.*` | findings, get-finding, create-finding, update-finding |
| `client.scope.*` | scopes, create-scope, update-scope, delete-scope |
| `client.filter.*` | filters, create-filter, update-filter, delete-filter |
| `client.environment.*` | envs, create-env, select-env, env-set, delete-env |
| `client.project.*` | projects, select-project |
| `client.hostedFile.*` | hosted-files, delete-hosted-file |
| `client.task.*` | tasks, cancel-task |
| `client.user.viewer()` / `client.health()` | viewer, health |
| `gql` documents | intercept-*, plugins, create-automate-session, fuzz |

## Workflow Examples

### IDOR Testing

```bash
npx -y tsx caido-client.ts search 'req.path.cont:"/api/user"' --limit 10
npx -y tsx caido-client.ts create-scope "IDOR-Test" --allow "*.target.com"
npx -y tsx caido-client.ts edit <request-id> --path /api/user/999
npx -y tsx caido-client.ts create-finding <request-id> --title "IDOR on /api/user/:id"
npx -y tsx caido-client.ts export-curl <request-id>
```

### Privilege Escalation Testing

```bash
npx -y tsx caido-client.ts search 'req.path.cont:"/admin"' --limit 10
npx -y tsx caido-client.ts edit <id> --method POST --body '{"role":"admin"}'
```

### Header Bypass Testing

```bash
npx -y tsx caido-client.ts edit <id> --set-header "X-Forwarded-For: 127.0.0.1"
npx -y tsx caido-client.ts edit <id> --set-header "X-Original-URL: /admin"
npx -y tsx caido-client.ts edit <id> --remove-header "X-CSRF-Token"
```

### Virtual-Host / Upstream Routing

```bash
npx -y tsx caido-client.ts replay <id> --connect-host 10.0.0.5 --connect-port 8443 --sni example.com
```

### Fuzzing

```bash
npx -y tsx caido-client.ts create-automate-session <request-id>
npx -y tsx caido-client.ts fuzz <session-id>
```

### Filter + Analyze

```bash
npx -y tsx caido-client.ts create-filter "API 4xx" --query 'req.path.cont:"/api/" AND resp.code.gte:400 AND resp.code.lt:500'
npx -y tsx caido-client.ts create-filter "Sensitive Data" --query '"password" OR "secret" OR "api_key" OR "token"'
npx -y tsx caido-client.ts search 'preset:"API 4xx"' --limit 20
```
