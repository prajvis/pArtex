# OAuth / OIDC Surface Mapper

**ID:** `hunt-oauth-oidc-surface-mapper`
**Category:** Authentication
**Kind:** Passive
**Colour:** `#a855f7`

## What it detects

Maps the OAuth/OIDC attack surface by detecting authorization endpoints, implicit flow usage, missing state and nonce parameters, client_secret exposure in query strings, redirect_uri path traversal attempts, authorization codes in redirect headers, known OAuth provider endpoints (Azure AD, Google, Cognito, Auth0, Okta), and postMessage wildcards in OAuth callback pages. References `skills/oauth-misconfiguration/`.

## Detection criteria

- OAuth/OIDC paths: `/oauth`, `/oauth2`, `/authorize`, `/token`, `/userinfo`, `/callback`, `/.well-known/openid-configuration`, `/auth/realms`
- Implicit flow: `response_type=token` in query or body (token exposed in URL fragment)
- Missing `state` parameter in authorization requests (CSRF vector)
- Missing `nonce` parameter in OIDC requests with `openid` scope (replay attack vector)
- `client_secret` in query string (should only be in POST body)
- `redirect_uri` with path traversal: `/../`, `%2e%2e%2f`, `%252e`
- OAuth authorization code in `Location` redirect header
- Known providers: `login.microsoftonline.com`, `accounts.google.com`, Cognito, Auth0, Okta
- `postMessage` with wildcard origin (`*`) in HTML responses (token theft vector)

## Signal output

- **Title:** `DETECT: OAuth/OIDC Endpoint`, `DETECT: OAuth Implicit Flow`, `DETECT: OAuth Missing State Parameter`, `DETECT: OIDC Missing Nonce Parameter`, `DETECT: Client Secret in Query String`, `DETECT: OAuth redirect_uri Path Traversal`, `DETECT: OAuth Code in Redirect`, `DETECT: Known OAuth Provider`, `DETECT: postMessage Wildcard Origin in OAuth Flow`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-oauth-oidc-surface-mapper:<host>:<path>:<detection-type>`

## False positive rate

**Low-Medium** — OAuth endpoint detection is structural and precise. Missing state/nonce checks may fire on non-standard OAuth implementations that use alternative CSRF protection. Provider detection is hostname-based and highly accurate.

## Next steps

- Map the complete OAuth flow: authorization endpoint, token endpoint, redirect URIs
- Test redirect_uri manipulation: subdomain matching, path traversal, open redirect chaining
- Verify state parameter is validated server-side (not just present)
- Test for authorization code reuse and token binding
- For implicit flow: check Referer header leakage and browser history exposure
- Test scope escalation by requesting additional scopes
- For known providers: check tenant-specific misconfigurations

## Community workflow overlap

No direct community workflow overlap. This workflow focuses specifically on OAuth/OIDC protocol-level weaknesses rather than general authentication issues.
