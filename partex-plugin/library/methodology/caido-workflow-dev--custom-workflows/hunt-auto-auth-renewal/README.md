# Auto Auth Renewal

**ID:** `hunt-auto-auth-renewal`
**Category:** Session Management
**Kind:** Passive
**Colour:** `#22c55e`

## What it detects

Monitors outgoing requests for expired or missing authentication tokens and automatically renews them before the request is sent. Supports Bearer tokens (`Authorization: Bearer <token>`), session cookies (named cookie replacement), custom headers (`X-Auth-Token`, API keys, etc.), and JWTs with automatic `exp` claim detection. Creates a finding when the login/refresh endpoint fails, alerting the tester to broken auth configuration. References `skills/`.

## Detection criteria

- **JWT expiry:** Decodes the JWT payload, reads the `exp` claim, and triggers renewal when `now >= exp - refreshBufferSeconds` (default 60s buffer)
- **Max-age timer:** For non-JWT tokens (opaque session IDs, API keys), triggers renewal after `maxTokenAgeSeconds` (default 1800s / 30 min)
- **Missing token:** If no cached token exists, triggers an immediate login request
- **Refresh token flow:** If `refreshUrl` is configured, tries the refresh endpoint first; falls back to full login if the refresh token is expired or missing
- **Login failure:** Creates a `DETECT:` finding when the configured login endpoint returns a non-2xx status or is unreachable
- **Path exclusion:** Requests to auth endpoints (configurable via `excludePaths`, plus auto-derived from `loginUrl`/`refreshUrl` paths) are skipped to prevent infinite loops
- **Host targeting:** When `targetHosts` is configured, only requests to matching hosts receive token injection
- **HTML guard:** Rejects `text/html` responses from the login endpoint (likely a redirect to a login page, not a token)

## Signal output

- **Title:** `DETECT: Auto Auth Renewal — Login Failed`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-auto-auth-renewal:<host>:login-failed`

## Configuration reference

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `authType` | string | `'bearer'` | Auth mechanism: `'bearer'`, `'cookie'`, or `'custom-header'` |
| `customHeaderName` | string | `'X-Auth-Token'` | Header name when `authType` is `'custom-header'` |
| `cookieName` | string | `'session_id'` | Cookie name when `authType` is `'cookie'` |
| `loginUrl` | string | — | Endpoint that returns a fresh auth token |
| `loginMethod` | string | `'POST'` | HTTP method for login request |
| `loginContentType` | string | `'application/json'` | Content-Type for login request. Use `'application/x-www-form-urlencoded'` for form-encoded logins |
| `loginBody` | string | — | Request body for login. JSON: `JSON.stringify({...})`. Form: `'user=x&pass=y'` |
| `loginExtraHeaders` | object | `{}` | Additional headers for login request |
| `refreshUrl` | string | `''` | Refresh token endpoint (leave empty to always use login) |
| `refreshMethod` | string | `'POST'` | HTTP method for refresh request |
| `refreshContentType` | string | `'application/json'` | Content-Type for refresh request |
| `refreshBody` | string | — | Refresh request body. Use `{{REFRESH_TOKEN}}` as placeholder |
| `tokenJsonPath` | string | `'access_token'` | Dot-notation path to token in JSON response |
| `refreshTokenJsonPath` | string | `'refresh_token'` | Dot-notation path to refresh token in JSON response |
| `extractFromSetCookie` | boolean | `false` | Extract token from `Set-Cookie` header instead of body |
| `refreshBufferSeconds` | number | `60` | Seconds before JWT `exp` to trigger early refresh |
| `maxTokenAgeSeconds` | number | `1800` | Force refresh after this many seconds (non-JWT fallback) |
| `targetHosts` | string[] | `[]` | Only inject tokens for these hosts. Empty = all in-scope. Supports `'*.example.com'` wildcards |
| `excludePaths` | string[] | `[...]` | Path prefixes to skip (auth endpoints auto-added from `loginUrl`/`refreshUrl`) |
| `csrfTokenJsonPath` | string | `''` | Dot-notation path to CSRF token in login JSON response (optional) |
| `csrfHeaderName` | string | `'X-CSRF-Token'` | Header name for injecting the CSRF companion token |

## False positive rate

**N/A** — this workflow is not a detection workflow. It creates findings only when the auth renewal process itself fails (login endpoint unreachable, bad credentials, wrong token path). These findings are operational alerts, not vulnerability signals.

## Known limitations

- **Single token only:** Only one auth token is cached at a time. To handle multiple tokens (e.g., different services), create multiple workflow instances with different CONFIG values.
- **No multi-step auth:** Does not support SAML, SSO redirects, or login pages that require a preceding CSRF token fetch. The login must be a single HTTP request.
- **Headers/cookies only:** Tokens are injected into request headers or cookies. Token-in-body injection (e.g., JSON body `{"token": "..."}`) is not supported.
- **Static login body:** The `loginBody` is a static string set at workflow load time. For dynamic bodies (e.g., TOTP codes), you must edit the code directly.
- **Requires Caido v0.40+:** The workflow uses `fetch()` for login requests, which requires Caido v0.40 or later. On older versions, token refresh silently no-ops.
- **Prefix path matching:** `excludePaths` uses prefix matching, not regex. `/login` will match `/login`, `/login/callback`, and `/login?foo=bar`, but not `/api/login`.

## Next steps

- **Configure:** Edit the `CONFIG` object in the JavaScript node with your target's login endpoint, credentials, and token extraction path
- **Scope:** Ensure the target host is in Caido's scope so the workflow triggers
- **Verify:** After enabling, replay a request and confirm the `Authorization` / `Cookie` / custom header is updated with a fresh token
- **Refresh tokens:** For OAuth2 flows, set `refreshUrl` and `refreshTokenJsonPath` to use the refresh token endpoint instead of re-logging in
- **Custom extraction:** For non-JSON responses or Set-Cookie based auth, toggle `extractFromSetCookie: true` and set `cookieName`
- **Host targeting:** Set `targetHosts` to limit token injection to specific hosts when testing multi-origin applications
- **CSRF tokens:** If the login response includes a CSRF token, set `csrfTokenJsonPath` and `csrfHeaderName` to auto-inject it alongside the auth token
