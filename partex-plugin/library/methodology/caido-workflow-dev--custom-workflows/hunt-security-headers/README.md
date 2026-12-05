# Missing Security Headers

**ID:** `hunt-security-headers`
**Category:** Headers & Security Configuration
**Kind:** Passive
**Colour:** `#6b7280`

## What it detects

Checks HTML application pages for missing security headers. Fires a single finding per host when 2 or more headers are absent, listing all missing headers. Only evaluates real application pages (must contain `<script`, `<link`, `<form`, or `<meta` tags) to avoid false positives on trivial HTML. HSTS and framing headers (X-Frame-Options / frame-ancestors) are not checked here — they are covered more thoroughly by `hunt-hsts-bypass-detector` and `hunt-clickjacking-surface` respectively. See `skills/csp-bypass/`.

## Detection criteria

- Only `text/html` responses with 2xx status codes
- Body must contain interactive HTML elements (`<script`, `<link`, `<form`, or `<meta`)
- Checks 5 headers:
  1. `X-Content-Type-Options` — must be `nosniff`
  2. `Referrer-Policy`
  3. `Permissions-Policy` (or legacy `Feature-Policy`)
  4. `Content-Security-Policy`
  5. `Cache-Control` — only checked when request cookies contain session/token/auth keywords
- Threshold: finding created only when 2+ headers are missing
- Note: HSTS is covered by `hunt-hsts-bypass-detector`; X-Frame-Options / frame-ancestors is covered by `hunt-clickjacking-surface`

## Signal output

- **Title:** `DETECT: N Security Headers Missing`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-security-headers:<host>`

## False positive rate

**Low** — Requires 2+ missing headers on a real application page. The interactive HTML tag requirement filters out API responses, redirects, and bare HTML stubs. Cache-Control is only checked on authenticated-looking requests.

## Next steps

Review the listed missing headers and recommend appropriate values. Verify header configuration across different response types and paths. For CSP, start with report-only mode.

## Community workflow overlap

None.
