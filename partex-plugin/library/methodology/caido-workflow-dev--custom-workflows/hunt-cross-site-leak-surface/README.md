# Cross-Site Leak Surface

**ID:** `hunt-cross-site-leak-surface`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies cross-site leak (XS-Leak) attack surface on 200 HTML responses by detecting missing Cross-Origin-Opener-Policy headers, CORS wildcard without cache control, iFrame-resizer library presence, frameable state-dependent endpoints without framing protections, and slow response timing oracle candidates.

## Detection criteria

- Missing `Cross-Origin-Opener-Policy` header on HTML 200 responses (enables window.opener, window.length, and window.closed leaks)
- `Access-Control-Allow-Origin: *` without `no-store` in Cache-Control (enables cross-origin timing attacks via cached CORS responses)
- `iframeResizer` or `iframe-resizer` library reference in response body (cross-origin size leak via postMessage)
- State-dependent paths (`/search`, `/profile`, `/dashboard`, `/account`, `/settings`, `/notifications`, `/inbox`, `/messages`, `/admin`, `/my-*`) without `X-Frame-Options` or CSP `frame-ancestors` (frame counting and size oracle leaks)
- Slow responses (roundtrip > 1,000ms) on search/query paths (`/search`, `/export`, `/report`, `/filter`, `/query`, `/find`, `/lookup`, `/autocomplete`, `/suggest`) indicating timing oracle candidates

## Signal output

- **Title:** `DETECT: Missing Cross-Origin-Opener-Policy`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-cross-site-leak-surface:<host>:<path>:<slug>`

## False positive rate

Medium

## Next steps

- Exploit missing COOP by opening the target in a cross-origin window and reading window.length or window.closed
- Use frame counting attacks on frameable state-dependent endpoints to infer user state
- Measure cross-origin timing differences on slow search/query endpoints to detect valid vs invalid queries
- Test cached CORS responses for timing-based state inference
- Check if iFrame-resizer postMessage leaks content dimensions to embedding pages
