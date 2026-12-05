# CSP Analyzer

**ID:** `hunt-csp-analyzer`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Analyzes Content-Security-Policy headers on HTML responses for common weaknesses that reduce or eliminate XSS protection. Also flags responses that are missing a CSP header entirely. Produces one finding per host since CSP is typically configured site-wide. See `skills/csp-bypass/`.

## Detection criteria

- Only `text/html` responses with 2xx status codes
- Body size must be under 500 KB
- If no CSP header is present, creates a "Missing CSP" finding
- If CSP is present, checks for 8 weakness categories:
  1. `'unsafe-inline'` in script-src — allows inline script execution
  2. `'unsafe-eval'` in script-src — allows eval() and similar APIs
  3. Wildcard `*` in `script-src` or `default-src` — scripts loadable from any origin
  4. Missing `script-src` with no `default-src` fallback — scripts unrestricted
  5. `object-src` not set to `'none'` — plugin-based XSS possible
  6. `base-uri` directive absent — base tag injection can hijack relative URLs
  7. Nonce-based CSP without `'strict-dynamic'` — propagated scripts not covered
  8. `data:` in script-src — script injection via data URIs

## Signal output

- **Title:** `DETECT: CSP Weaknesses (N issues)` / `DETECT: Missing Content-Security-Policy`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-csp-analyzer:<host>`

## False positive rate

**Low** — CSP analysis is deterministic. Missing CSP findings are always valid (the header is either present or not). Weakness checks use exact string matching against well-known insecure directives. The per-host dedup ensures only one finding per target regardless of how many pages are visited.

## Next steps

For missing CSP: implement a Content-Security-Policy header starting with report-only mode. For weak CSP: remove `unsafe-inline` and `unsafe-eval`, replace wildcards with explicit origin allowlists, add `object-src 'none'` and `base-uri 'self'`, and consider adopting nonce-based CSP with `strict-dynamic`.

## Community workflow overlap

None.
