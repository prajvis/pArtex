# Interesting Response Code Patterns

**ID:** `hunt-response-code-patterns`
**Category:** Miscellaneous High-Value
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies HTTP response code anomalies that indicate attack surface: 403 Forbidden responses with HTML bodies (potentially bypassable via path normalization, encoding, or header tricks), 401 responses missing the required `WWW-Authenticate` header (ad-hoc auth), redirect responses with substantial bodies (data leak before redirect), 500 Internal Server Errors on normal paths (unhandled input reaching backend), 405 Method Not Allowed (method surface mapping), and 502/503 errors leaking backend infrastructure details. See `skills/reverse-proxy-misconfiguration/`.

## Detection criteria

- 403 with HTML body > 50 chars (classifies source as WAF, proxy, or application)
- 401 without `WWW-Authenticate` response header
- 301-308 redirects with HTML body > 200 chars
- 500 on paths that don't contain `/error`, `/500`, `/exception`, etc.
- 405 with or without `Allow` header
- 502/503 with backend/upstream error messages in body

## Signal output

- **Title:** `DETECT: 403 Forbidden with HTML Body` / `DETECT: 500 Error on Normal Path` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-resp-codes:<host>:<method>:<path>:<slug>`

## False positive rate

**Medium** — 403 and 500 responses are common during normal browsing. Static assets are filtered out to reduce noise. The 405 detection is informational. 502/503 with backend info is always significant.

## Next steps

For 403: try path normalization (`/./admin`, `//admin`), URL encoding, `X-Original-URL` / `X-Rewrite-URL` headers, method override. For 401: test alternate auth schemes. For 500: replay with fuzzed parameters to find injection points. For 405: test all HTTP methods.

## Community workflow overlap

None — no community workflow covers response code anomaly analysis.
