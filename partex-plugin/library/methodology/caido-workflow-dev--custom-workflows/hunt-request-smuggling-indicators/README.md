# Request Smuggling Indicators

**ID:** `hunt-request-smuggling-indicators`
**Category:** SSRF & Request Manipulation
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies infrastructure patterns that indicate request smuggling attack surface. Detects TE+CL header coexistence, multi-hop proxy infrastructure (mixed server technologies, CDN + backend mismatches, Via headers), H2C upgrade requests, suspicious hop-by-hop Connection header values, and HTTP/2 downgrade indicators. See `skills/request-smuggling/`.

## Detection criteria

- Request contains both `Transfer-Encoding` and `Content-Length` headers (CL.TE / TE.CL vector)
- Response shows multi-hop proxy indicators: `Server` + `X-Powered-By` technology mismatch, multiple `Via` entries, CDN + different backend, `X-Forwarded-For` leaked in response
- H2C upgrade header (`Upgrade: h2c`) in request
- Suspicious `Connection` header values beyond standard `keep-alive`/`close` (hop-by-hop header manipulation)
- `Alt-Svc` with HTTP/2 or HTTP/3 combined with proxy indicators (H2.CL / H2.TE downgrade surface)

## Signal output

- **Title:** `DETECT: TE+CL Coexistence in Request` / `DETECT: Multi-Hop Proxy Infrastructure` / `DETECT: H2C Upgrade Request` / `DETECT: Suspicious Connection Header Values` / `DETECT: HTTP/2 Downgrade Surface`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-req-smuggling:<host>:<slug>`

## False positive rate

**Medium** — TE+CL coexistence is a strong signal. Multi-hop proxy detection is informational but accurately identifies increased attack surface. H2C upgrade and Connection header findings require manual confirmation.

## Next steps

Use smuggler.py, HTTP Request Smuggler (Burp extension), or manual techniques to confirm smuggling. Test CL.TE and TE.CL variants. For H2C, attempt cleartext HTTP/2 upgrade through the proxy. For multi-hop setups, test for differential request parsing between layers.

## Community workflow overlap

**content-length-mismatch** — The community workflow checks Content-Length vs actual body size discrepancies. This workflow complements it by detecting the infrastructure conditions (TE+CL, multi-hop proxies, H2C) that enable smuggling attacks. **multiple-server-headers** — The community workflow detects multiple Server header values. This workflow uses technology mismatch as one of several multi-hop proxy signals.
