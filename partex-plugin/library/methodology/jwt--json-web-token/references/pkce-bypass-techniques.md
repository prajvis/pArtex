# PKCE Bypass Techniques

PKCE (Proof Key for Code Exchange) bypass techniques for OAuth/OIDC flows that use JWTs. PKCE was designed to protect authorization code flows from interception, but implementation flaws can render it ineffective.

## Techniques

### Downgrade to Plain Method

If authorization server accepts `code_challenge_method=plain`, `code_verifier` equals `code_challenge` — PKCE provides no protection since attacker who intercepts challenge (visible in authorization request) can use it directly as verifier.

**Test**: Initiate authorization with `code_challenge_method=plain` instead of `S256`. If accepted, capture `code_challenge` from authorization URL and use it as `code_verifier` in token exchange.

### Code Verifier Reuse

If server does not bind `code_verifier` to specific authorization code, attacker can reuse previously captured `code_verifier` with stolen authorization code.

**Test**:
1. Complete legitimate OAuth flow, capturing `code_verifier` you generated
2. Obtain victim's authorization code (via redirect_uri manipulation, Referer leak, etc.)
3. Submit token exchange using victim's code with your previously used `code_verifier`
4. If token is returned, PKCE binding is broken

### Missing PKCE Enforcement

Server accepts authorization code exchange without any `code_verifier` parameter, even when PKCE was used during authorization request.

**Test**: Initiate authorization flow with PKCE parameters (`code_challenge`, `code_challenge_method`), capture returned authorization code, then submit token exchange request with `code_verifier` parameter completely omitted. If token is returned, PKCE is not enforced.

### S256 Implementation Flaws

Server does not properly validate SHA-256 hash relationship between `code_verifier` and `code_challenge`.

**Test**:
1. Initiate authorization with valid `code_challenge` (SHA-256 hash of your verifier)
2. At token exchange, send completely different `code_verifier` that does not hash to original challenge
3. If token is returned, S256 verification is broken

Variants:
- Server accepts any string as `code_verifier` regardless of hash match
- Server compares strings directly instead of hashing (treats S256 as plain)
- Server truncates verifier before hashing, allowing partial matches

### PKCE with Implicit Flow

Some implementations add PKCE parameters to flows where they do not apply, creating false confidence.

- implicit flow (`response_type=token`) returns tokens directly in URL fragment — PKCE does not protect against token theft in this context
- hybrid flow (`response_type=code token`) exposes token regardless of PKCE on code
- Test whether application falls back to implicit flow when PKCE fails

### PKCE Downgrade via Response Type Change

**Test**: If application uses `response_type=code` with PKCE, try changing to `response_type=token` (implicit flow) which bypasses PKCE entirely since no code exchange occurs.

## Impact

Successful PKCE bypass restores authorization code interception attack surface that PKCE was designed to mitigate. Combined with redirect_uri manipulation, open redirect, or Referer leakage, this enables authorization code theft leading to account takeover.

## Tools

- `jwt_tool.py` — decode and inspect tokens obtained through bypassed flows
- Burp Suite — intercept and modify PKCE parameters in OAuth requests
- Custom scripts to generate `code_challenge`/`code_verifier` pairs for testing
