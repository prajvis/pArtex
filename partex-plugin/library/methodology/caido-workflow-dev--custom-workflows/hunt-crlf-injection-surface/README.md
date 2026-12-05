# CRLF Injection Surface

**ID:** `hunt-crlf-injection-surface`
**Category:** Injection
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies CRLF injection and HTTP response splitting attack surfaces. Detects CRLF character sequences in request URLs (`%0d%0a`, `%0a`, `%0d`), including double-encoded variants (`%250d%250a`), Unicode escapes (`%u000d`, `%u000a`), UTF-8 multibyte bypasses (`%E5%98%8A`, `%E5%98%8D`), and literal `\r\n` sequences. Detects query parameter values reflected verbatim in response headers (`Location`, `Set-Cookie`, `Content-Type`, `Content-Language`, `Access-Control-Allow-Origin`, `Refresh`, and arbitrary `X-*` headers), which constitutes the core header injection surface. Provides high-confidence redirect reflection detection: for 301/302/303/307/308 responses, checks whether the `Location` header value contains any query parameter value, flagging the primary CRLF exploitation vector. References `skills/crlf-injection/`.

## Detection criteria

- **CRLF sequences in URL:** `%0d%0a`, `%0a` (standalone), `%0d` (standalone), `%250d%250a`, `%250a`, `%250d`, `%u000d`, `%u000a`, `%E5%98%8A`, `%E5%98%8D`, `\r\n`, `\n` literals
- **Header reflection:** Any query parameter value (≥3 chars, non-trivial, non-numeric) appearing verbatim in: `Location`, `Set-Cookie`, `Content-Type`, `Content-Language`, `Access-Control-Allow-Origin`, `X-Redirect-To`, `X-Location`, `Refresh`, or any response `X-*` header
- **Redirect reflection:** HTTP 301/302/303/307/308 response where `Location` header contains any query parameter value (≥3 chars, non-trivial, non-numeric)
- **False positive filters:** Skips values shorter than 3 characters; skips common tokens (`true`, `false`, `en`, `json`, `html`, `xml`, `text`, `get`, `post`, `1`, `0`, `null`, `undefined`); skips pure numeric values

## Signal output

- **Title:** `DETECT: CRLF Sequence in Request URL (<encoding>)`, `DETECT: Parameter Reflected in Response Header (<param> → <header>)`, `DETECT: Redirect Location Reflects Parameter Value (<param>)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-crlf-injection-surface:<host>:<path>:<signal-slug>`

## False positive rate

**Low for redirect reflection** — `Location` header reflecting a user parameter is a definitive injection surface. **Low-to-medium for general header reflection** — verbatim parameter reflection in response headers is a strong signal; false positives can occur when applications legitimately echo back a `lang` or `format` value into `Content-Language`/`Content-Type` but the skip-list reduces this significantly. **Medium for CRLF sequence detection** — the presence of CRLF sequences in a URL indicates active testing or malicious traffic; the actual exploitability depends on server-side handling.

## Next steps

- For header reflection: send `param=value%0d%0aX-Injected: crlf-test` and check if `X-Injected` appears in response headers
- For redirect reflection: inject `%0d%0aSet-Cookie: sess=hijacked; Path=/; HttpOnly` after the reflected value
- Test `Location` injection for open redirect: `?redirect=https://evil.com%0d%0a`
- Test `Set-Cookie` injection for session fixation and cookie theft
- Test `Content-Type` injection for MIME confusion attacks
- Chain CRLF with XSS: inject `%0d%0aContent-Type: text/html%0d%0a%0d%0a<script>alert(1)</script>` in response-splitting contexts
- For UTF-8 multibyte bypasses: verify server decodes `%E5%98%8A` as LF — indicates WAF bypass potential

## Community workflow overlap

None — no community workflows cover CRLF injection detection.
