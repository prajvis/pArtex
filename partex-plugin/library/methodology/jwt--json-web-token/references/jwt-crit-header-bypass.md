# JWT `crit` Header Bypass

JWS `crit` (Critical) header parameter (RFC 7515 §4.1.11) lists header parameter names that recipient MUST understand and process. Any unrecognized name listed in `crit` is required by spec to cause entire JWS to be rejected. Many JWT libraries either ignore `crit` header entirely, or process parameters listed inside `crit` *before* signature verification — both behaviors enable bypasses that downgrade signature checks, force algorithm coercion, or smuggle attacker-controlled processing logic past validator.

## Spec-Compliant Behavior

```
{
  "alg": "RS256",
  "crit": ["b64", "exp"],
  "b64": false,
  "exp": 9999999999
}
```

Compliant validator must:

1. Confirm every name in `crit` is understood by implementation (or in application's profile).
2. Reject JWS if any name is unknown.
3. Perform parameter's processing semantics (e.g., RFC 7797 `b64:false` changes signing input encoding).

## Bypass Variants

### Variant 1 — `crit` is silently ignored

Affected libraries historically include early versions of `node-jose`, `jose-py` (`python-jose` <= 3.3.0), `nimbus-jose-jwt` <= 7.9, and several Go forks of `dgrijalva/jwt-go` (original is unmaintained). When `crit` is ignored, attacker can list any custom name and validator will not reject token — useful when chained with libraries that *also* skip claim validation when unknown header is present.

### Variant 2 — Custom `crit` parameter shifts validation logic

If application's own JWT-handling middleware reads custom claims via `crit` header — e.g., "skip-exp" flag — listing that parameter in `crit` and setting it to permissive value can disable expiration or audience checks before signature is verified.

```
{
  "alg": "HS256",
  "crit": ["skipExp", "skipAud"],
  "skipExp": true,
  "skipAud": true
}
```

Test this whenever application advertises (in docs or error strings) custom JWT extensions.

### Variant 3 — RFC 7797 `b64:false` detached payload confusion

When `crit: ["b64"]` and `b64: false` are honored, signing input changes from `base64url(header).base64url(payload).` to `base64url(header).<raw-payload>.`. Validators that fail to switch encoding modes will compute signature over wrong byte sequence and either:

- Reject all valid `b64:false` tokens (safe), or
- Accept any signature when raw payloads contain bytes that collide with expected base64 form (unsafe — observed in patched CVE-2022-21449-adjacent flows).

### Variant 4 — `crit` value type confusion

Spec requires `crit` to be non-empty array of strings. Some validators accept single string (`"crit": "b64"`) or object (`"crit": {"b64": true}`) and skip processing entirely because type does not match their parser. Always test:

```
"crit": "exp"
"crit": {"exp": true}
"crit": []
"crit": null
```

## Detection

```http
GET /api/me HTTP/2
Host: target.example.com
Authorization: Bearer <jwt>
```

1. Decode original JWT.
2. Add `"crit": ["nonExistentParam"]` and `"nonExistentParam": "x"` to header (re-sign if you have secret, or combine with `alg:none` / signature stripping if not).
3. Replay through Caido. Spec-compliant server returns 401; vulnerable server returns 200.

## Forged Token Construction

```python
import jwt
header = {"alg": "HS256", "crit": ["isAdmin"], "isAdmin": True}
payload = {"sub": "victim", "isAdmin": False}
token = jwt.encode(payload, "weak-secret", algorithm="HS256", headers=header)
```

If validator processes `crit` parameters before signature verification (Variant 2), `isAdmin: true` from header is consumed by downstream code even though payload says `false`.

## Affected Libraries (historical)

| Library | Vulnerable Versions | Behavior |
|---------|--------------------|----------|
| `node-jose` | < 0.11.0 | `crit` silently ignored |
| `python-jose` | <= 3.3.0 | No `crit` enforcement on JWS verify |
| `jsonwebtoken` (Node) | All — does not implement `crit` | Always ignores |
| `nimbus-jose-jwt` | <= 7.9 | Custom `crit` names not whitelisted → reject; some forks bypass |
| `go-jose/v2` | <= 2.5.x | `crit` not enforced unless explicit `WithDeferredKeyManagementValidation` |
| `panva/jose` (Node) | All current | Enforced — used as positive control |

## Real-World Impact

- Bypass `exp` to use stolen JWTs indefinitely.
- Bypass `aud` to use JWT minted for service against service B.
- Coerce `b64:false` mode to confuse downstream proxy that re-validates JWT against original signing input.
- Smuggle `isAdmin` or role claim via header when application reads `crit`-listed parameters as authoritative.

## Remediation Reference

- Reject any JWS containing `crit` header parameter unless every listed name is on server-side allowlist of understood extensions.
- Process `crit`-listed parameters **only after** signature verification succeeds.
- Reject `crit` values that are not non-empty string arrays.
- Pin JWS library to version that implements RFC 7515 §4.1.11 strictly (e.g., `panva/jose`).
- For RFC 7797 detached/raw payloads: maintain separate verification code path that explicitly opts in.

## References

- [RFC 7515 §4.1.11 — Critical Header Parameter](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.11)
- [RFC 7797 — JWS Unencoded Payload Option](https://datatracker.ietf.org/doc/html/rfc7797)
- [Auth0 JWT Library Vulnerabilities — Tim McLean (2015)](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/)
- [panva/jose `crit` enforcement docs](https://github.com/panva/jose/blob/main/docs/jwt/verify/interfaces/JWTVerifyOptions.md)
