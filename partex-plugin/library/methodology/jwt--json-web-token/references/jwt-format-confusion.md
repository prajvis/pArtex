# JWT and Bearer Token Format Confusion

Surprising number of authentication middlewares accept *any* non-empty `Authorization: Bearer ...` value as valid session — or accept wrong *kind* of token (ID token where access token expected, refresh token where access token expected, opaque API key where signed JWT expected). Misconfiguration is structural: validator believes right token format is only one its callers will ever send, and application's frontend cooperates by always sending right one. Attacker-controlled clients are not constrained.

These bugs are easy to miss because symptom is benign-looking 200 responses — but impact ranges from auth bypass to cross-token-type privilege confusion.

## Failure Modes

### Mode 1 — `Authorization` header present, not parsed

```http
GET /api/me HTTP/2
Host: api.target.example.com
Authorization: Bearer x
```

Some middlewares short-circuit "is header set?" without decoding token. Common in early-stage Express apps that wrap real auth behind `if (req.headers.authorization)` and treat absence as only invalid case. 200 response to `Bearer x` is conclusive.

### Mode 2 — JWT shape required but not validated

Middleware confirms token has three dot-separated base64url segments (looks like JWT) but never verifies signature or even algorithm. Test:

```http
Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.x
```

Header decodes to `{"alg":"none"}`, payload to `{"sub":"admin"}`. If server returns 200 and response body reflects `admin` semantics, signature verification is absent. (See also [jwt-signature-verification-bypass.md](jwt-signature-verification-bypass.md).)

### Mode 3 — ID token accepted at access-token endpoint

OIDC ID tokens (`id_token`) are designed for client-side identity assertions, not API authorization. Their `aud` is client_id, not resource server. When backend accepts ID token's signature as proof of authentication, it inherits all of OIDC's design assumptions — including that ID tokens are not revocable per-session, can be issued silently via `prompt=none`, and may have much longer lifetimes than access tokens.

**Test:**

1. Complete OIDC login. Capture both `id_token` and `access_token` from token response.
2. Replace bearer in API request:

```http
GET /api/v1/account HTTP/2
Authorization: Bearer <id_token>
```

If 200, resource server accepts ID tokens. Confirm by:

- Logging out user (revoking access token) and replaying ID token — if still 200, ID token is not revocation-aware.
- Inspecting `aud` — if it matches client_id than `api://` URI, resource server isn't checking audience.

### Mode 4 — Refresh token accepted as access token

Refresh tokens are typically opaque, long-lived (days to months), and only meant for `/oauth/token` endpoint with `grant_type=refresh_token`. If they're accepted as bearers on resource server, attacker gets long-lived superuser key.

```http
GET /api/v1/account HTTP/2
Authorization: Bearer <refresh_token>
```

If 200, refresh tokens are honored everywhere. Often pairs with token storage misconfiguration (refresh stored in `localStorage`) to escalate XSS into long-term persistence.

### Mode 5 — Cross-service token reuse without `aud` check

Tokens issued by IdP for service (`aud: "api-a"`) sent to service B (`aud: "api-b"`). When B verifies signature against shared IdP JWKS but doesn't check `aud`, A-token authenticates B requests as same user. See [jwt-audience-mismatch.md](jwt-audience-mismatch.md) for deeper variant.

### Mode 6 — API key accepted where JWT expected

Reverse: static API key accepted on user-context endpoints. If API key has tenant-wide scope, it auths *as* most-privileged user.

```http
Authorization: Bearer <static-api-key-from-docs>
```

Pairs with leaked-secret findings.

### Mode 7 — Authentication scheme confusion

```http
Authorization: Basic <base64(jwt:)>
Authorization: Token <jwt>
Authorization: Bearer <jwt>, Bearer <jwt2>
```

Validators that split on whitespace and grab second token can be fed two values; first may be legitimate scheme, second injected token. Or, server reads from multiple headers (`X-Auth-Token`, `Authorization`, cookie) and picks whichever is present — letting attacker downgrade from strong to weak credential.

## Enumeration Methodology

Use Caido Replay to build small matrix of sentinel values per endpoint:

| Token sent | Expected on strict server | Tells you... |
|------------|----------------------------|--------------|
| (no header) | 401 | Baseline |
| `Bearer ` (empty value) | 401 | Empty-string handling |
| `Bearer x` | 401 | Truthy-only check |
| `Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.x` | 401 | alg:none / sig check |
| `Bearer <expired-jwt>` | 401 | `exp` check |
| `Bearer <victim-id-token>` | 401 if access expected | ID/access confusion |
| `Bearer <victim-refresh-token>` | 401 | Refresh/access confusion |
| `Bearer <other-aud-jwt>` | 401 | `aud` enforcement |
| `Bearer <random-32-bytes-base64>` | 401 | Opaque-token confusion |

Run matrix against:

- `/api/v1/me` (always trips first)
- most privileged endpoint discovered (e.g., admin, billing, file download)
- internal-looking endpoints found via JS source maps

Any 200 in cells where 401 is expected is finding.

### Caido Workflow

1. Send known-good authenticated request to Caido Replay.
2. Save 8 variants of request, each with different sentinel from matrix.
3. Use Caido's "Send all" to fire them in order.
4. Diff status codes and response sizes.

## Differentiating Mode 3 vs Mode 5

Both look like "weird token accepted." To tell them apart:

- Decode `aud` claim of each token before sending.
- ID token has `aud == client_id`; access token typically has `aud == "api://..."` or service identifier.
- If accepted token has `aud == client_id`, you have Mode 3 (ID-token confusion).
- If accepted token has `aud == different-service`, you have Mode 5 (audience confusion).

Both warrant separate report titles because remediations differ.

## Real-World Patterns

- **Cognito.** Default code samples often show backends verifying `id_token` signature without distinguishing `token_use` ("id" vs "access"). `token_use` claim must be enforced.
- **Auth0.** ID tokens can be requested with arbitrarily long lifetimes via `id_token_lifetime` rule overrides; if accepted as access tokens, persistence is automatic.
- **Express middleware copy-paste.** Many tutorials show `app.use((req,res,next) => { if (req.headers.authorization) next(); })` as "auth" — accepts anything.

## Impact

- Authentication bypass with arbitrary string (Mode 1).
- Privilege escalation via wrong-token-type acceptance (Modes 3–5).
- Persistence beyond logout, since wrong-token-type often skips revocation list.
- Lateral movement across microservices when audience is unenforced.

## Remediation Reference

- Validate token *type* explicitly: check `typ` header for JWT, check `token_use` for Cognito, check `iss` and `aud` for OIDC, reject opaque values where JWTs are expected.
- Distinguish ID tokens from access tokens — never accept ID tokens at resource servers.
- Reject refresh tokens on any endpoint other than `/oauth/token` with `grant_type=refresh_token`.
- Pin algorithm allowlist server-side; reject tokens whose algorithm is not in list.
- Maintain per-token-type validators than generic `verify(token)` helper.
- Log and alert on bearer values that fail decoding entirely (Mode 1 detector).

## References

- [RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens](https://datatracker.ietf.org/doc/html/rfc9068)
- [OIDC Core 1.0 §3.1.3.7 — ID Token Validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)
- [Cognito `token_use` claim](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html)
- [Auth0 — Don't use ID tokens to call APIs](https://auth0.com/docs/secure/tokens/id-tokens)
