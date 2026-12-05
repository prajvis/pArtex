# HTTP Method Discovery

**ID:** `hunt-http-method-discovery`
**Category:** SSRF & Request Manipulation
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Maps all available HTTP methods per endpoint when a response includes an `Allow` header, typically from 405 Method Not Allowed responses. Flags dangerous methods (PUT, DELETE, PATCH, TRACE, CONNECT) that may enable unauthorized operations or cross-site tracing attacks. See `skills/http-parameter-pollution/`.

## Detection criteria

- Response contains an `Allow` header listing available HTTP methods
- TRACE method present: Cross-Site Tracing (XST) attack surface (high confidence)
- PUT, DELETE, PATCH methods present: state-changing operations (medium confidence)
- Full method inventory reported for pentester reference

## Signal output

- **Title:** `DETECT: TRACE Method Allowed (XST Surface)` / `DETECT: Dangerous HTTP Methods Available` / `DETECT: HTTP Methods Enumerated via Allow Header`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-method-discovery:<host>:<path>:<slug>`

## False positive rate

**Low** -- The Allow header explicitly lists supported methods. TRACE findings are reliably actionable. Dangerous method findings require verification of authorization controls.

## Next steps

Send requests with each discovered method (PUT, DELETE, PATCH) to test for unauthorized operations. For TRACE, send a request with sensitive headers to confirm the server reflects them in the response body.

## Community workflow overlap

Complements `hunt-verb-tampering-surface` which tests for method override bypasses.
