# Timing Attack Surface

**ID:** `hunt-timing-attack-surface`
**Category:** Miscellaneous High-Value
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies timing attack surface: endpoints with unusually high roundtrip times (>5s) indicating processing-heavy operations exploitable for DoS, authentication endpoints where timing differences may enable user enumeration, localhost references in API responses that may be DNS-rebinding targets, and very short cache TTLs combined with CORS headers indicating race-condition-sensitive content. See `skills/denial-of-service/`.

## Detection criteria

- Roundtrip time > 5000ms on non-static paths (flags search, auth, and general endpoints)
- POST requests to `/login`, `/auth`, `/signin`, etc. with any status code (timing oracle candidate)
- `127.0.0.1` or `localhost` URLs in JSON/JavaScript responses (DNS rebinding target)
- `Cache-Control: max-age<=5` combined with `Access-Control-Allow-Origin` header

## Signal output

- **Title:** `DETECT: Slow Response — Processing-Heavy Endpoint` / `DETECT: Auth Endpoint — Timing Oracle Candidate` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-timing:<host>:<path>:<slug>`

## False positive rate

**High** — Slow responses can occur for many benign reasons (large payloads, network latency, cold starts). Auth endpoints are always flagged as timing oracle candidates since the risk is inherent to the pattern. Localhost references are common in development-targeted responses. Use these signals as starting points for targeted timing analysis, not as confirmed findings.

## Next steps

For slow endpoints: replay with increasingly complex inputs to test for amplification (ReDoS, SQL wildcard, deep nesting). For auth timing: send batches of requests with valid vs invalid usernames and measure timing distribution. For DNS rebinding: test if the service trusts the Host header for origin validation.

## Community workflow overlap

None — no community workflow covers timing analysis or DNS rebinding detection.
