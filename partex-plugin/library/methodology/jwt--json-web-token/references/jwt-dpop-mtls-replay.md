# Sender-Constrained JWT Bypass — DPoP and mTLS Replay

Modern OAuth deployments bind access tokens to specific client key so that stolen token cannot be replayed by attacker who lacks corresponding private key. Two RFCs in production are:

- **RFC 9449 — DPoP (Demonstration of Proof-of-Possession).** client embeds SHA-256 thumbprint of its public key in access token's `cnf.jkt` claim and proves possession on every API call by sending one-time `DPoP` proof JWT alongside bearer token.
- **RFC 8705 — Mutual TLS Sender-Constrained Tokens.** token's `cnf.x5t#S256` claim contains SHA-256 thumbprint of client's TLS certificate. Resource server enforces that TLS connection it terminates was authenticated with that certificate.

Both are routinely *partially* implemented — token issuer mints constrained token but downstream resource server, gateway, or microservice fails to enforce binding. Resulting bug allows full token replay from any client.

## DPoP — Quick Recap

DPoP proof is JWT with following structure:

```
Header:
{
  "typ": "dpop+jwt",
  "alg": "ES256",
  "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." }
}

Payload:
{
  "jti": "<unique-id>",
  "htm": "POST",
  "htu": "https://api.target.example.com/v1/transfer",
  "iat": 1714158000,
  "ath": "base64url(SHA-256(access_token))"   // RFC 9449 §4.3
}

Signature: ES256(header.payload, client_private_key)
```

Associated access token contains:

```
"cnf": { "jkt": "base64url(SHA-256(JWK))" }
```

Correct resource server validates:

1. `DPoP` header proof JWT signature.
2. `htm` matches request method.
3. `htu` matches request URL.
4. `iat` is within acceptable skew (typically 60s).
5. `jti` has not been seen before (replay cache).
6. `ath` matches bearer token hash.
7. **thumbprint of `jwk` matches `cnf.jkt` in access token.**

Step 7 is binding — and most commonly skipped check.

## DPoP Bypass Tests

### Test 1 — Drop `DPoP` header entirely

```http
GET /api/v1/account HTTP/2
Host: api.target.example.com
Authorization: Bearer <dpop-bound-access-token>
```

Correct server returns `401 invalid_token use_dpop_nonce`. Vulnerable server returns 200 — token's `cnf` claim is ignored.

### Test 2 — Send proof signed with attacker key

Generate fresh ES256 key pair, build proof whose `jwk` header is attacker's key, and send it alongside legitimately-issued access token:

```python
from jwcrypto import jwk, jwt
attacker_key = jwk.JWK.generate(kty='EC', crv='P-256')
proof = jwt.JWT(
    header={"typ": "dpop+jwt", "alg": "ES256", "jwk": attacker_key.export_public(as_dict=True)},
    claims={"jti": "test-1", "htm": "GET", "htu": "https://api.target.example.com/v1/account", "iat": int(time.time())}
)
proof.make_signed_token(attacker_key)
print(proof.serialize())
```

Replay access token + this proof. If server accepts, it is verifying proof signature against `jwk` (which is attacker-controlled) without checking `cnf.jkt`.

### Test 3 — Mismatched `htm` / `htu`

Replay proof against different endpoint (e.g., proof was for `/v1/account` but you call `/v1/transfer`) or with different method (`POST` proof, sent on `GET`). Vulnerable server accepts both.

### Test 4 — Stale proof / replay cache absent

Capture single proof JWT and resend it 100 times. RFC 9449 requires server to track `jti` and reject duplicates. Server without replay cache returns 200 every time.

### Test 5 — Missing `ath` enforcement

When `ath` (access-token hash) is absent or wrong, proof should be rejected. Forge proof for token A, then send it with token B. If accepted, `ath` is not checked — proof is decoupled from token.

## mTLS (RFC 8705) Bypass Tests

### Test 1 — Drop client certificate

Some resource servers extract certificate thumbprint from TLS termination layer (load balancer, reverse proxy) via forwarded header — e.g., `X-SSL-Client-Cert-Hash`, `X-Client-Cert-SHA256`, `X-Forwarded-Client-Cert`. If LB sets header only when mTLS succeeded but upstream service trusts header *without* requiring it to be present, direct connection that bypasses LB (internal IP, alternate vhost, exposed origin) is unconstrained.

```http
GET /api/v1/account HTTP/2
Host: origin.api.target.example.com
Authorization: Bearer <mtls-bound-access-token>
```

If server returns 200 without any client cert, `cnf.x5t#S256` is not enforced.

### Test 2 — Spoof forwarded thumbprint header

```http
GET /api/v1/account HTTP/2
Host: api.target.example.com
Authorization: Bearer <mtls-bound-access-token>
X-Forwarded-Client-Cert: Hash=<thumbprint-from-cnf-claim>
```

If upstream microservice trusts `X-Forwarded-Client-Cert` from LB but LB allows it through unfiltered from external clients (header sanitization gap), attacker can claim legitimate thumbprint without holding matching key.

### Test 3 — Different cert, same thumbprint claim

Connect with mTLS using *any* valid client certificate (self-signed accepted in some test environments). If server validates TLS handshake but does not compare presented certificate's thumbprint to token's `cnf.x5t#S256`, replay succeeds.

## Token Issuer-Side Checks

Even when resource server is strict, *issuer* may accept malformed proofs:

- Request token at `/oauth/token` without `DPoP` header. If issuer mints token with no `cnf` claim (instead of rejecting), downstream servers cannot enforce binding.
- Request token whose `DPoP` proof's `htu` is `/some/other/path`. RFC 9449 requires proof's `htu` to match token endpoint URL. Many issuers don't check.

## Validation Quick Script

```bash
# 1. Capture a legitimate request from the mobile app or SPA via Caido.
# 2. Note the access token, DPoP header, and target endpoint.
# 3. Strip the DPoP header and resend through Caido Replay.
# 4. If 200 → binding not enforced.

# Same for mTLS: replay through curl without --cert.
curl -H "Authorization: Bearer <token>" \
     https://api.target.example.com/v1/account
```

## Real-World Case Patterns

- **Auth0 fapi-2 deployments** historically returned `cnf.jkt`-bearing tokens but Edge gateways routed `/api/legacy/*` paths to service with no DPoP middleware.
- **Open Banking UK** APIs that mandated MTLS commonly trusted forwarded `X-FAPI-Client-Cert` header without validating it came from LB.
- **Microsoft Identity Platform** introduced DPoP for SPA flows in 2024; some Azure App Service binding tiers fronting custom APIs forwarded `Authorization` but not `DPoP`.

## Impact

- Stolen tokens (XSS exfil, mobile extraction, log scrape) become fully replayable from attacker infrastructure.
- Defeats entire purpose of moving from bearer to sender-constrained tokens.
- High-value in regulated contexts (FAPI, Open Banking, eIDAS) where sender-constraint is compliance requirement.

## Remediation Reference

- DPoP: validate `cnf.jkt == base64url(SHA-256(jwk))` from proof. Maintain `jti` replay cache for proof's lifetime.
- mTLS: enforce `cnf.x5t#S256 == SHA-256(presented client cert DER)` at resource server using TLS context, never forwarded header (or, if forwarding, strip header at edge and re-set it server-side).
- Reject tokens without `cnf` claim from constrained-only endpoints.
- Test enforcement on every microservice path, not edge gateway.

## References

- [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)
- [RFC 8705 — OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens](https://datatracker.ietf.org/doc/html/rfc8705)
- [RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens (`cnf` claim)](https://datatracker.ietf.org/doc/html/rfc9068)
- [Auth0 — Implementing DPoP](https://auth0.com/docs/secure/sender-constrained-tokens/dpop)
- [FAPI 2.0 Security Profile §5.3](https://openid.net/specs/fapi-2_0-security-profile.html)
