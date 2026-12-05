---
name: json-web-token
description: "Test JWT: alg:none bypass, weak secret forgery, algorithm confusion, header injection (jku/jwk/kid/x5c), ECDSA attacks, missing verification, token disclosure. Use on JWT auth, JSON Web Tokens, RS256/HS256 confusion, kid injection → auth bypass."
tags: [worker]
---

# JSON Web Token (JWT)

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

JWT vulns arise from weak secrets, insecure algorithm handling, missing sig verification, exploitable header params — all forge tokens to bypass auth or escalate privs. Exploits typically yield full ATO or admin access on any JWT-authed API/web app.

## Reconnaissance & Detection

- Decode JWTs in Authorization headers, cookies, response bodies: `jwt_tool.py JWT -p` or jwt.io
- Inspect `alg` header: HS256 → brute-force; RS256 → algorithm confusion; ES256 → ECDSA attacks; `none` → likely accepted
- Inspect header params for `kid`, `jku`, `jwk`, `x5c` — each = distinct injection surface
- Inspect payload claims: `sub`, `role`, `isAdmin`, `email`, `iss` — ID claims controlling access
- Check framework: ASP.NET Boilerplate, Flask, Docker-deployed → likely hardcoded/default secrets
- Check if app is SPA (React/Angular) with SSO redirect — may enforce auth client-side only
- Probe error responses on API endpoints for JWT-format strings (three dot-separated base64url segments)
- Check for AWS ALB auth headers (`x-amzn-oidc-data`) → shared regional JWK
- Modify non-critical JWT payload claim and resubmit — 200 returned = sig not verified

## Caido HTTPQL Presets

Pre-imported preset aliases surface this skill's attack surface, detection signals, and exploitability markers in Caido HTTP history. See [references/caido-httpql-presets.md](references/caido-httpql-presets.md) for alias inventory. Query with `preset:"<alias>"` in Caido HTTPQL panel.

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|------------------------|-----------|-----------|
| HMAC-signed JWT (HS256/HS384/HS512) | Brute-force weak secret with hashcat `-m 16500` or `jwt_tool -C -d` | [jwt-overview.md](references/jwt-overview.md) |
| Framework is ASP.NET Boilerplate or ASP.Net Zero | Predict secret: `<ProjectName>_C421AAEE0D114E9C`; forge admin token | [hardcoded-default-jwt-secret-forgery.md](references/hardcoded-default-jwt-secret-forgery.md) |
| Framework is Flask; app from tutorial or scaffold | Test known defaults (`SomethingNotEntirelySecret`, etc.) with flask-unsign | [hardcoded-default-jwt-secret-forgery.md](references/hardcoded-default-jwt-secret-forgery.md) |
| App deployed from official Docker image | Inspect image for hardcoded `APPLICATION_SECRET` / `SECRET_KEY` ENV vars | [hardcoded-default-jwt-secret-forgery.md](references/hardcoded-default-jwt-secret-forgery.md) |
| Modified JWT payload returns same 200 response | Server not verifying signature — substitute claims directly | [jwt-signature-verification-bypass.md](references/jwt-signature-verification-bypass.md) |
| JWT used in email confirmation or invite link | No sig check on out-of-band tokens — modify email/user ID claims | [jwt-signature-verification-bypass.md](references/jwt-signature-verification-bypass.md) |
| SPA with SSO redirect; session storage JWT | Client-side auth only — bypass redirect in DevTools, probe API without token | [jwt-signature-verification-bypass.md](references/jwt-signature-verification-bypass.md) |
| Server accepts `alg: none`, `None`, or `NONE` | Strip signature, submit unsigned token | [jwt-alg-none-uuid-prng-privilege-escalation.md](references/jwt-alg-none-uuid-prng-privilege-escalation.md) |
| User IDs in JWT are UUIDs generated client-side | Predict UUID via Math.random() PRNG cracking + alg:none | [jwt-alg-none-uuid-prng-privilege-escalation.md](references/jwt-alg-none-uuid-prng-privilege-escalation.md) |
| RS256-signed JWT; RSA public key accessible | Algorithm confusion: sign with public key as HMAC secret (HS256) | [jwt-attack-techniques-comprehensive.md](references/jwt-attack-techniques-comprehensive.md) |
| JWT header contains `jwk` parameter | Inject attacker-controlled JWK directly in header | [jwt-attack-techniques-comprehensive.md](references/jwt-attack-techniques-comprehensive.md) |
| JWT header contains `jku` parameter | Replace jku URL with attacker-hosted JWKS; try domain bypass variants | [jwt-attack-techniques-comprehensive.md](references/jwt-attack-techniques-comprehensive.md) |
| JWT header contains `kid` parameter | Test kid path traversal (`../../dev/null`) and SQL injection | [jwt-attack-techniques-comprehensive.md](references/jwt-attack-techniques-comprehensive.md) |
| JWT header contains `x5c` parameter | x5c certificate injection with attacker-generated cert | [jwt-attack-techniques-comprehensive.md](references/jwt-attack-techniques-comprehensive.md) |
| ES256/ES384/ES512 JWT + Java backend (JDK 15–18) | Send blank ECDSA signature (64 zero bytes) — passes Java verification | [ecdsa-jwt-signature-attacks.md](references/ecdsa-jwt-signature-attacks.md) |
| Two ES256 JWTs with matching `r` values in signature | ECDSA nonce reuse — recover private key algebraically | [ecdsa-jwt-signature-attacks.md](references/ecdsa-jwt-signature-attacks.md) |
| Verbose API error contains base64url JWT-format string | JWT leaked in error response — extract and replay | [jwt-token-disclosure-and-theft.md](references/jwt-token-disclosure-and-theft.md) |
| SPA builds API URLs from URL parameters without sanitization | Client-side path traversal + on-origin redirect steals auth headers | [jwt-token-disclosure-and-theft.md](references/jwt-token-disclosure-and-theft.md) |
| Reverse proxy fronts API; path traversal in resource IDs | Internal service JWT reflected in error path | [jwt-token-disclosure-and-theft.md](references/jwt-token-disclosure-and-theft.md) |
| Refresh endpoint accepts both access + refresh token | Cross-user binding — use attacker refresh + victim expired access token | [jwt-refresh-token-cross-user-binding-bypass.md](references/jwt-refresh-token-cross-user-binding-bypass.md) |
| AWS ALB `x-amzn-oidc-data` JWT header visible | Shared regional JWK — forge JWT from attacker-owned ALB | [aws-alb-shared-jwk-jwt-forgery.md](references/aws-alb-shared-jwk-jwt-forgery.md) |
| Sign in with Apple / OIDC; email used as identity claim | Test whether issuer validates email at token generation | [oidc-issuer-email-claim-not-validated-forgery.md](references/oidc-issuer-email-claim-not-validated-forgery.md) |
| AES-CBC encrypted token without HMAC (non-JWT) | Padding oracle + JSON duplicate key → forge admin encrypted token | [cbc-padding-oracle-json-token-forgery.md](references/cbc-padding-oracle-json-token-forgery.md) |
| Azure AD SAML app; attacker previously had access | OBO flow with `saml2` token type bypasses re-authentication | [azure-ad-saml-persistence-oauth-obo.md](references/azure-ad-saml-persistence-oauth-obo.md) |
| Azure B2C custom policy with `TokenEncryptionKeyContainer` | RSA public key encryption misuse → forge refresh token | [azure-b2c-crypto-misuse-rsa-public-key-token-forgery.md](references/azure-b2c-crypto-misuse-rsa-public-key-token-forgery.md) |
| Unauthenticated POST endpoint returns a signed JWT | Unauthenticated JWT generation endpoint — retrieve token for any user | [unauthenticated-jwt-generation-endpoint.md](references/unauthenticated-jwt-generation-endpoint.md) |
| OAuth flow uses PKCE; code exchange endpoint accessible | PKCE bypass: downgrade to plain, missing enforcement, verifier reuse | [pkce-bypass-techniques.md](references/pkce-bypass-techniques.md) |
| JWT accepted by multiple microservices sharing signing key | Audience mismatch: cross-service token reuse, missing `aud` validation | [jwt-audience-mismatch.md](references/jwt-audience-mismatch.md) |
| Multi-tenant IdP (Azure AD, Auth0); `aud`/`tid` in token | Cross-tenant token reuse via missing tenant-specific audience check | [jwt-audience-mismatch.md](references/jwt-audience-mismatch.md) |
| JWT header contains `crit` parameter (any value) | List custom names in `crit` to bypass claim/sig validation; type-confuse `crit` itself | [jwt-crit-header-bypass.md](references/jwt-crit-header-bypass.md) |
| HMAC-signed JWT; signature comparison appears non-constant-time (latency differs by guess) | Byte-by-byte signature recovery via remote timing oracle | [jwt-hmac-timing-attack.md](references/jwt-hmac-timing-attack.md) |
| Mobile app (Android / iOS / RN / Flutter) caches JWT on-device | Extract token from SharedPreferences, Keychain, AsyncStorage, secure_storage via Frida/objection | [jwt-mobile-storage-extraction.md](references/jwt-mobile-storage-extraction.md) |
| JWT contains `cnf.jkt` (DPoP) or `cnf.x5t#S256` (mTLS) claim | Test sender-constraint enforcement: drop DPoP, swap proof key, mismatch htm/htu, no replay cache | [jwt-dpop-mtls-replay.md](references/jwt-dpop-mtls-replay.md) |
| Endpoint accepts `Authorization: Bearer x` (any non-empty value) | Bearer-shape-only check; test with arbitrary string, ID token, refresh token, cross-aud JWT | [jwt-format-confusion.md](references/jwt-format-confusion.md) |
| ID token from OIDC accepted at resource API endpoint | Token-type confusion — replay `id_token` as access token; check `token_use` enforcement | [jwt-format-confusion.md](references/jwt-format-confusion.md) |

## Methodology

1. **ID JWT usage** — Locate tokens in Authorization headers, cookies, response bodies. Decode header + payload with `jwt_tool.py JWT -p`. Record `alg`, header params (`kid`, `jku`, `jwk`, `x5c`), all payload claims.
2. **Check missing sig verification** — Modify non-critical payload claim, resubmit. 200 = no verification — proceed to claim substitution ATO via [jwt-signature-verification-bypass.md](references/jwt-signature-verification-bypass.md).
3. **Test algorithm attacks** — `alg:none` (`jwt_tool -X a`), RS256→HS256 confusion (`jwt_tool -X k -pk public.pem`), JWK injection (`jwt_tool -X i`), JKU injection (`jwt_tool -X s`). See [jwt-attack-techniques-comprehensive.md](references/jwt-attack-techniques-comprehensive.md).
4. **Probe header params** — `kid` present: test path traversal (`../../dev/null`) + SQLi. `jku` present: try domain whitelist bypasses (subdomain, fragment, credentialed URL).
5. **Target hardcoded/default secrets** — ID framework. Derive predictable secret (ASP.NET Boilerplate formula), test known defaults (Flask tutorials), inspect Docker images, brute-force with `hashcat -m 16500`. See [hardcoded-default-jwt-secret-forgery.md](references/hardcoded-default-jwt-secret-forgery.md).
6. **Test token disclosure** — Send unauth/malformed requests to all API endpoints. Check error responses for JWT-format strings. Test path traversal in URL resource ID segments.
7. **Escalate with forged token** — Once signing path identified, modify role/admin/identity claims + demo privesc with privileged API action.
8. **Document PoC** — Capture original token, forged token, target endpoint, HTTP response confirming privilege, root cause.

> **Adapt to context.** Methodology is preferred starting framework, not rigid checklist. With target-specific knowledge — architecture, framework, observed behaviour, prior findings — re-prioritise, skip steps, modify techniques. If documented techniques yield nothing, step back: target tech stack, unusual behaviours, untested attack variations? Generate hypotheses, test before concluding.

## Technique Reference Index

### Core References

| Reference | Covers |
|-----------|--------|
| [jwt-overview.md](references/jwt-overview.md) | Full JWT attack taxonomy, tools (jwt_tool, hashcat, jws2pubkey), remediation |
| [jwt-attack-techniques-comprehensive.md](references/jwt-attack-techniques-comprehensive.md) | alg:none, RS256→HS256, jwk/jku/x5c injection, kid path traversal and SQLi, jku domain bypass |

### Signature Bypass and Forgery

| Reference | Covers |
|-----------|--------|
| [jwt-signature-verification-bypass.md](references/jwt-signature-verification-bypass.md) | Missing verification: session tokens, invite/email flows, SPAs, email link context |
| [jwt-alg-none-uuid-prng-privilege-escalation.md](references/jwt-alg-none-uuid-prng-privilege-escalation.md) | alg:none acceptance combined with Math.random() UUID PRNG prediction |
| [ecdsa-jwt-signature-attacks.md](references/ecdsa-jwt-signature-attacks.md) | Java ECDSA null signature (CVE-2022-21449), nonce reuse private key recovery |
| [hardcoded-default-jwt-secret-forgery.md](references/hardcoded-default-jwt-secret-forgery.md) | ASP.NET Boilerplate formula, Flask defaults, Docker ENV hardcoded secrets, Redash |

### Token Disclosure and Theft

| Reference | Covers |
|-----------|--------|
| [jwt-token-disclosure-and-theft.md](references/jwt-token-disclosure-and-theft.md) | JWT in verbose errors, internal JWT via path traversal + replay, SPA header theft chain |

### Token Flow Attacks

| Reference | Covers |
|-----------|--------|
| [jwt-refresh-token-cross-user-binding-bypass.md](references/jwt-refresh-token-cross-user-binding-bypass.md) | Refresh + expired access token cross-user binding bypass |
| [unauthenticated-jwt-generation-endpoint.md](references/unauthenticated-jwt-generation-endpoint.md) | UI-gated but API-unprotected JWT generation endpoint |

### Platform and Cryptographic Attacks

| Reference | Covers |
|-----------|--------|
| [aws-alb-shared-jwk-jwt-forgery.md](references/aws-alb-shared-jwk-jwt-forgery.md) | AWS ALB shared regional JWK — forge JWT via attacker-owned ALB |
| [oidc-issuer-email-claim-not-validated-forgery.md](references/oidc-issuer-email-claim-not-validated-forgery.md) | OIDC issuer accepts arbitrary email claim in token request |
| [azure-ad-saml-persistence-oauth-obo.md](references/azure-ad-saml-persistence-oauth-obo.md) | Azure AD OBO flow returns SAML token bypassing app access controls |
| [azure-b2c-crypto-misuse-rsa-public-key-token-forgery.md](references/azure-b2c-crypto-misuse-rsa-public-key-token-forgery.md) | Azure B2C RSA public key encryption misuse → token forgery |
| [cbc-padding-oracle-json-token-forgery.md](references/cbc-padding-oracle-json-token-forgery.md) | AES-CBC unauthenticated encryption + JSON duplicate-key token forgery |

### PKCE & Audience Attacks

| Reference | Covers |
|-----------|--------|
| [pkce-bypass-techniques.md](references/pkce-bypass-techniques.md) | PKCE downgrade to plain, missing enforcement, verifier reuse, S256 flaws |
| [jwt-audience-mismatch.md](references/jwt-audience-mismatch.md) | Cross-service token reuse, array aud bypass, cross-tenant IdP attacks |

### Modern Protocol & Implementation Attacks

| Reference | Covers |
|-----------|--------|
| [jwt-crit-header-bypass.md](references/jwt-crit-header-bypass.md) | RFC 7515 `crit` header ignored / processed before sig verify / type confusion; `b64:false` mode |
| [jwt-hmac-timing-attack.md](references/jwt-hmac-timing-attack.md) | Non-constant-time HMAC comparison → byte-by-byte signature recovery; statistical noise reduction |
| [jwt-mobile-storage-extraction.md](references/jwt-mobile-storage-extraction.md) | Android SharedPreferences/Keystore, iOS Keychain accessibility, AsyncStorage, flutter_secure_storage |
| [jwt-dpop-mtls-replay.md](references/jwt-dpop-mtls-replay.md) | RFC 9449 DPoP and RFC 8705 mTLS sender-constrained token enforcement gaps |
| [jwt-format-confusion.md](references/jwt-format-confusion.md) | Bearer-shape-only checks, ID-token-as-access-token, refresh-token replay, scheme confusion |

### Standards & Specifications

| Reference | Covers |
|-----------|--------|
| [rfc7515-jws.md](references/rfc7515-jws.md) | JSON Web Signature — JWS structure, header parameters (alg, jku, jwk, kid, x5c), serialization |
| [rfc7516-jwe.md](references/rfc7516-jwe.md) | JSON Web Encryption — JWE structure, key management, encryption process |
| [rfc7517-jwk.md](references/rfc7517-jwk.md) | JSON Web Key — JWK format, key types, JWK Set, key identification |
| [rfc7518-jwa.md](references/rfc7518-jwa.md) | JSON Web Algorithms — HMAC, RSA, ECDSA, AES algorithm definitions and requirements |
| [rfc7519-jwt.md](references/rfc7519-jwt.md) | JSON Web Token — JWT claims (iss, sub, aud, exp), validation rules, unsecured JWTs |
| [rfc7638-jwk-thumbprint.md](references/rfc7638-jwk-thumbprint.md) | JSON Web Key Thumbprint — JWK thumbprint computation for key identification |
| [rfc8725-jwt-best-practices.md](references/rfc8725-jwt-best-practices.md) | JWT Best Current Practices — algorithm verification, claim validation, key management |
