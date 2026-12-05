# JWT Weakness Analyzer

**ID:** `hunt-jwt-weakness-analyzer`
**Category:** Authentication
**Kind:** Passive
**Colour:** `#a855f7`

## What it detects

Identifies JWT tokens in Authorization headers, Cookie headers, AWS ALB headers, Set-Cookie response headers, and response bodies. For each JWT found, analyzes the header and payload for algorithm weaknesses (alg:none, HS256 on RSA endpoints, missing algorithm), missing expiration claims, sensitive PII in plaintext claims, privilege escalation fields, key injection vectors (jku URL, embedded jwk, kid path traversal), UUIDv1 subject predictability, Java ECDSA blank signature (CVE-2022-21449), and known weak framework patterns (ASP.NET Boilerplate). References `skills/`.

## Detection criteria

- **JWT sources:** `Authorization: Bearer`, `Cookie` header, `x-amzn-oidc-data` (AWS ALB), `Set-Cookie` response header, response body
- **Algorithm weaknesses:** `alg: none`, missing `alg`, `HS256` (potential RSA confusion)
- **Empty signature:** trailing dot with no signature bytes
- **Key injection:** `jku` URL in header, embedded `jwk` key, `kid` with path traversal (`../`, `/dev/null`, `/proc/`, `/etc/`)
- **Missing expiration:** no `exp` claim in payload
- **Sensitive claims:** `email`, `password`, `secret`, `ssn`, `credit_card`, `phone` in plaintext
- **Privilege claims:** `role`, `roles`, `isAdmin`, `is_admin`, `admin`, `scope`, `permissions`, `groups`
- **UUIDv1 subject:** `sub` claim matching UUIDv1 pattern (13th char is "1")
- **CVE-2022-21449:** ECDSA algorithm with blank signature (Java Psychic Signatures)
- **Framework patterns:** ASP.NET Boilerplate claims (`AbpSession`, `aspnetboilerplate.com`)

## Signal output

- **Title:** `DETECT: JWT Algorithm None`, `DETECT: JWT Empty Signature`, `DETECT: JWT Uses HS256`, `DETECT: JWT kid Path Traversal`, `DETECT: JWT jku Header Present`, `DETECT: JWT Embedded JWK Key`, `DETECT: JWT ECDSA Blank Signature (CVE-2022-21449)`, `DETECT: JWT Missing Expiration`, `DETECT: JWT Contains Sensitive Claims`, `DETECT: JWT Privilege Claims`, `DETECT: JWT UUIDv1 Subject`, `DETECT: JWT ASP.NET Boilerplate Pattern`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-jwt-weakness-analyzer:<host>:<path>:<detection-type>`

## False positive rate

**Low-Medium** — JWT detection uses a strict regex requiring the `eyJ` prefix and proper base64url structure. Algorithm and claim analysis operates on parsed JSON, so false positives from non-JWT strings are rare. HS256 detection may flag legitimate symmetric signing; context determines if it represents a real weakness.

## Next steps

- For `alg:none` or empty signature: forge a token with modified claims and test acceptance
- For HS256: obtain the RS256 public key and use it as HMAC secret to sign a forged token
- For jku/jwk: host a malicious JWK Set URL or embed your own key pair
- For kid traversal: sign with known file contents (e.g., `/dev/null` = empty string)
- For privilege claims: modify claim values and re-sign if key is weak
- For missing exp: test if stolen tokens remain valid indefinitely
- For CVE-2022-21449: send ECDSA JWT with blank signature against Java backends

## Community workflow overlap

No community workflows analyze JWT token structure. This workflow fills a gap by performing deep JWT header and payload analysis for authentication testing.
