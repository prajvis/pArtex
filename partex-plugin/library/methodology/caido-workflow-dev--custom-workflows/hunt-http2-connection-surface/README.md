# HTTP/2 Connection Surface

**ID:** `hunt-http2-connection-surface`
**Category:** Infrastructure (Derived)
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Identifies hosts with HTTP/2 or HTTP/3 protocol support that creates attack surface for connection coalescing attacks, CONTINUATION flood DoS (CVE-2023-44487 / Rapid Reset), and reverse proxy misconfiguration. A single per-host finding is created aggregating all detected indicators. See `skills/reverse-proxy-misconfiguration/`.

## Detection criteria

**A) HTTP/2 and HTTP/3 support:**
- `Alt-Svc: h2` — HTTP/2 advertised
- `Alt-Svc: h3` or `Alt-Svc: h3=":443"` — HTTP/3 (QUIC) advertised; removes IP-address match requirement for connection coalescing
- `Upgrade: h2` or `Upgrade: h2c` — HTTP/2 upgrade offered over cleartext

**B) Connection coalescing risk factors:**
- `Set-Cookie` with wildcard `Domain=.example.com` combined with HTTP/2 — browsers may reuse a single HTTP/2 connection for multiple origins sharing the wildcard TLS certificate
- `:status` pseudo-header present in response — HTTP/2 binary framing indicator

**C) Proxy layer indicators:**
- `Server: envoy` — Envoy proxy detected; common in connection routing misconfiguration scenarios
- `Via` header combined with HTTP/2 — proxy-terminated HTTP/2 where the downstream proxy may mishandle framing
- `CF-Ray` (Cloudflare) or `X-CDN` combined with `Alt-Svc: h3` — CDN-terminated QUIC

**D) HTTP/2-specific features:**
- `Alt-Svc: h3=":443"` specifically — QUIC on standard port; coalescing does not require IP match

## Signal output

- **Title:** `DETECT: HTTP/2 Connection Surface`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-http2:<host>` (one finding per host across all paths)
- **Confidence:** High when h3/QUIC or 3+ indicators present; Medium otherwise

## False positive rate

**Low** — Header-based detection of a real protocol capability. HTTP/2 is widespread but the finding is a surface indicator, not a confirmed vulnerability. The value is in identifying coalescing-eligible hosts for follow-on testing.

## Next steps

1. Enumerate other subdomains sharing the same wildcard TLS certificate (check `Subject Alternative Names`)
2. Test whether HTTP/2 connection coalescing allows one browser tab to inject requests cross-origin via a shared connection
3. Check whether the target is affected by HTTP/2 Rapid Reset (CVE-2023-44487) by sending a stream of HEADERS+RST_STREAM frames
4. For Envoy/proxy targets: test h2c upgrade path and request smuggling at the HTTP/1.1-to-HTTP/2 boundary
5. For QUIC targets: test 0-RTT replay attack surface

## Community workflow overlap

No significant overlap with existing community workflows. The community `multiple-server-headers` workflow detects inconsistent `Server` headers which can complement coalescing findings but serves a different detection purpose.
