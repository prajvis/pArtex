# Cache Poisoning Surface

**ID:** `hunt-cache-poisoning-surface`
**Category:** Caching & Proxies
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies cache poisoning attack surface by detecting CDN cache indicators combined with potentially unkeyed header reflections, public caching of authenticated responses, multi-layer proxy/CDN infrastructure, Next.js RSC cache surface, and Alt-Svc-based cache key pollution vectors. These patterns indicate that responses may be cacheable and manipulable by attackers who can inject values through unkeyed request components. See `skills/web-cache-deception/`.

## Detection criteria

- Unkeyed headers (`X-Forwarded-Host`, `X-Host`, `X-Original-URL`, `X-Rewrite-URL`, etc.) reflected in the response body
- `Cache-Control: public` on responses to requests containing auth cookies/headers
- CDN cache HIT indicators (`CF-Cache-Status`, `X-Cache`, `X-Varnish-Cache`, etc.) combined with `Vary: User-Agent`
- Next.js RSC headers (`RSC`, `X-Nextjs-Cache`) indicating server component caching
- Multiple CDN/proxy layers detected simultaneously (Cloudflare + Varnish, CloudFront + Akamai, etc.)
- `Alt-Svc` header on cached responses (protocol-level cache key pollution)

## Signal output

- **Title:** `DETECT: Unkeyed Header Reflected (<header>)` / `DETECT: Public Cache on Authenticated Response` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-cache-poisoning:<host>:<path>:<slug>`

## False positive rate

**Medium** — Unkeyed header reflection is a strong signal but requires confirmation that the header is actually unkeyed (not part of the cache key). Public caching of authenticated responses may be intentional for static assets. Multi-layer proxy detection is informational.

## Next steps

Use param-miner or manual testing to confirm unkeyed headers by sending a request with a unique header value and checking if a second request without the header returns the poisoned response. For public cache on auth responses, verify if the cached content contains user-specific data.

## Community workflow overlap

**hostname-in-response** — The community workflow detects any host header reflection in the body. This workflow extends that by focusing specifically on cache poisoning vectors: unkeyed headers beyond just Host, CDN cache status correlation, authenticated response caching, and infrastructure fingerprinting.
