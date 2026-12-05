# Web Cache Deception Surface

**ID:** `hunt-web-cache-deception-surface`
**Category:** Caching & Proxies
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies web cache deception attack surface by detecting cache HIT responses, static extension appending that returns HTML, cacheable authenticated responses missing proper cache directives, dynamic responses without cache controls, unkeyed header reflection, URL delimiter probes in request paths, and cache poisoning DoS via protocol downgrade headers.

## Detection criteria

- Cache HIT with Age > 0 via `X-Cache`, `CF-Cache-Status`, `X-Cache-Status`, `X-Varnish-Cache`, `X-Fastly-Cache`, or `X-Proxy-Cache` response headers
- Static file extension in path (`.css`, `.js`, `.jpg`, `.png`, `.gif`, `.ico`, `.svg`, `.woff`, `.pdf`, etc.) returning `text/html` with status 200
- Authenticated requests (session/auth/token cookies or Authorization header) returning 200 HTML without `no-store`, `private`, or `no-cache` directives
- 200 HTML responses with no Cache-Control header and no Pragma: no-cache
- Unkeyed header reflection: values from `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Original-URL`, `X-Rewrite-URL` reflected in response body
- URL delimiter patterns in request path (semicolon-dot, null byte `%00`, encoded hash `%23`, encoded path traversal `%2e%2e%2f`, encoded slash `%2f`) returning 200
- Cache poisoning DoS via `X-Forwarded-SSL: off`, `X-Forwarded-Scheme: http`, or `X-Forwarded-Proto: http` triggering redirect responses

## Signal output

- **Title:** `DETECT: Cache HIT with Age Header`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-wcd-surface:<host>:<path>:<slug>`

## False positive rate

Low

## Next steps

- Append static file extensions (`.css`, `.js`, `.png`) to authenticated pages and check if private content is cached
- Request the cached URL from an unauthenticated session to confirm deception
- Test URL delimiter tricks to cause path confusion between origin server and cache
- Inject values via unkeyed headers and verify they persist in cached responses
- Test protocol downgrade headers to confirm cache poisoning DoS potential
