# Rate Limit Absence

**ID:** `hunt-rate-limit-absence`
**Category:** Access Control
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies authentication-sensitive POST endpoints that show no evidence of rate limiting. Checks for the absence of both HTTP 429 status codes and standard rate limit response headers on login, password reset, OTP verification, registration, and similar endpoints. See `skills/broken-access-control/`.

## Detection criteria

- POST requests only
- Path matches auth-sensitive patterns: `login`, `signin`, `authenticate`, `password`, `forgot`, `reset`, `otp`, `mfa`, `2fa`, `verify`, `confirm`, `register`, `signup`, `send-otp`, `send-code`, `resend`
- NOT flagged if response status is 429 (rate limiting exists)
- NOT flagged if any rate limit headers are present: `X-RateLimit-Limit/Remaining/Reset`, `X-Rate-Limit-Limit/Remaining/Reset`, `RateLimit-Limit/Remaining/Reset`, `Retry-After`
- Flagged only when NO rate limiting indicators are found

## Signal output

- **Title:** `DETECT: Rate Limit Absence (/path)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-rate-limit-absence:<host>:<path>`

## False positive rate

**Medium** — Some endpoints may enforce rate limiting server-side without exposing headers (e.g., account lockout after N attempts). A single request observation cannot confirm true absence of rate limiting; the finding indicates that no client-visible rate limiting mechanism was detected.

## Next steps

Send 50-100 rapid requests with varied credentials to confirm rate limiting is truly absent. Check if the application locks accounts after failed attempts (a separate control from HTTP rate limiting). Test for credential stuffing and brute-force viability on login endpoints, and OTP exhaustion on verification endpoints.

## Community workflow overlap

None.
