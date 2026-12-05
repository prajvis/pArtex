# Reverse Proxy Misconfiguration

**ID:** `hunt-reverse-proxy-misconfig`
**Category:** Caching & Proxies
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies reverse proxy misconfiguration attack surface by detecting IP ACL bypass headers with internal IPs, ESI injection surface, encoded path traversal acceptance, proxy-restricted endpoints, wildcard TLS certificate exposure, ACL bypass via IP spoofing on restricted paths, and host header manipulation.

> **Note:** Multi-hop proxy chain detection (Via header) and front/back architecture fingerprinting (Server vs X-Powered-By mismatch) are handled by `hunt-request-smuggling-indicators` to avoid overlap.

## Detection criteria

- IP ACL bypass headers (`X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `X-Originating-IP`, `CF-Connecting-IP`, `X-Cluster-Client-IP`) containing internal IP addresses (127.0.0.1, 10.x.x.x, 172.16-31.x.x, 192.168.x.x, ::1, localhost)
- Surrogate-Control header present (ESI processing surface)
- ESI tags (`<!--esi` or `<esi:`) found in response body
- Encoded path traversal sequences (`%2e%2e%3b`, `%252e`, `%u002e`, `%c0%ae`, `%ef%bc%8f`, `..;`) returning 2xx/3xx responses
- Restricted admin/internal paths (`/admin`, `/internal`, `/actuator`, `/debug`, `/metrics`, `/console`, `/server-status`, `/.env`, `/swagger`, `/api-docs`) returning 403 or 401
- 200 response on restricted paths when IP bypass headers with internal IPs are present
- Host header containing `@` character or port-only values
- Wildcard TLS certificate patterns or Subject Alternative Name references in response body

## Signal output

- **Title:** `DETECT: IP ACL Bypass Headers with Internal IPs` (and others per detection)
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-proxy-misconfig:<host>:<path>:<slug>`

## False positive rate

Medium

## Next steps

- Test path normalization bypass on restricted endpoints using `..;/`, URL encoding, trailing dots, and case variation
- Attempt IP ACL bypass by adding internal IP forwarding headers
- Test ESI injection via reflected parameters with `<esi:include>` tags
- Verify ACL bypass on restricted paths with spoofed internal IP headers
