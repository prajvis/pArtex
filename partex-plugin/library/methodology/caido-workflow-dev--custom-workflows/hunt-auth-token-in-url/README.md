# Auth Token in URL Detector

**ID:** `hunt-auth-token-in-url`
**Category:** Authentication / Information Disclosure
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies authentication tokens, API keys, session IDs, and OAuth authorization codes exposed in URL query parameters. Also detects tokens in redirect `Location` headers and token leakage via `Referer` headers. URL-exposed tokens are logged in browser history, server access logs, proxy caches, and leaked to third parties through the Referer header. References `skills/`.

## Detection criteria

- **Sensitive query parameters:** `token`, `access_token`, `api_key`, `apikey`, `api-key`, `session`, `session_id`, `sessionid`, `code`, `secret`, `key`, `auth`, `authorization`, `bearer`, `jwt`, `refresh_token`, `id_token`, `auth_token`, `password`, `passwd`, `reset_token`, `verification_token`
- **OAuth code flow:** `code=` parameter with `state=` present (OAuth authorization code)
- **Base64url tokens:** query parameter values matching `[A-Za-z0-9_-]{32,}` pattern
- **JWT in URL:** base64url value starting with `eyJ` in JWT three-part format
- **Redirect tokens:** `code`, `access_token`, `token`, `id_token` in `Location` header on 3xx responses
- **Referer leakage:** sensitive parameters present in the request `Referer` header (cross-origin token leak)
- **Length guards:** `code` requires 10+ chars, `key` requires 8+ chars to reduce false positives

## Signal output

- **Title:** `DETECT: Auth Token in URL (<param>)`, `DETECT: JWT Token in URL (<param>)`, `DETECT: Potential Token in URL (<param>)`, `DETECT: Auth Token in Redirect URL (<param>)`, `DETECT: Token Leaking via Referer (<param>)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-auth-token-in-url:<host>:<path>:<detection-type>`

## False positive rate

**Low-Medium** — Parameter name matching is precise against a curated list of known token parameter names. Short values for ambiguous parameters (`code`, `key`) are filtered out. Base64url detection requires 32+ character values, reducing noise from non-token query parameters.

## Next steps

- Check `Referrer-Policy` response header (should be `no-referrer` or `strict-origin-when-cross-origin`)
- Verify if tokens in URLs are single-use and short-lived
- Test if OAuth codes can be replayed or have extended validity
- Check server access logs for token exposure
- Recommend moving tokens to `Authorization` header or POST request body
- For Referer leakage: confirm cross-origin token exposure to third-party domains

## Community workflow overlap

No community workflows detect tokens in URL parameters. This workflow fills a gap by analyzing query strings, redirect headers, and Referer headers for authentication token exposure.
