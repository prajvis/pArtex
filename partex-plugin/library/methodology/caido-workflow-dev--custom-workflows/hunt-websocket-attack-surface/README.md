# WebSocket Attack Surface

**ID:** `hunt-websocket-attack-surface`
**Category:** Cloud & Infrastructure
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Maps the complete WebSocket attack surface: upgrade endpoints (101 responses), negotiated protocols and extensions, authentication presence/absence on upgrade requests, CSWSH indicators (missing/null Origin), compression extensions (permessage-deflate for side-channel attacks), and WebSocket URLs discovered in JavaScript bundles. See `skills/reverse-proxy-misconfiguration/`.

## Detection criteria

- HTTP 101 Switching Protocols responses
- Requests with `Upgrade: websocket` + `Connection: Upgrade` headers
- `Sec-WebSocket-Accept`, `Sec-WebSocket-Protocol`, `Sec-WebSocket-Extensions` response headers
- Missing auth cookies/headers on WebSocket upgrade requests
- Missing or null `Origin` header on upgrade requests
- `permessage-deflate` extension negotiated
- `new WebSocket("wss://...")` or WebSocket URLs in JavaScript responses

## Signal output

- **Title:** `DETECT: WebSocket Endpoint` / `DETECT: WebSocket URL in JavaScript`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-websocket:<host>:<path>:<slug>`

## False positive rate

**Low** — WebSocket upgrade detection is definitive. WebSocket URLs in JS are reliable indicators. The significance depends on what data flows over the WebSocket and whether auth is enforced.

## Next steps

Test CSWSH by connecting from a cross-origin HTML page. Inject payloads into WebSocket messages (XSS, command injection, SQL injection). Check if the WebSocket endpoint accepts connections without authentication tokens.

## Community workflow overlap

None — no community workflow covers WebSocket attack surface mapping.
