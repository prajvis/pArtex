# CORS Misconfiguration Detector

**ID:** `hunt-cors-misconfiguration`
**Category:** SSRF & Request Manipulation
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies CORS misconfigurations that may allow cross-origin data theft or state-changing attacks. Checks for wildcard origin with credentials, origin reflection, null origin trust, subdomain trust with credentials, and dangerous HTTP methods with permissive origin settings. See `skills/cross-site-request-forgery/`.

## Detection criteria

- `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true` (spec violation)
- Origin reflection: request `Origin` header value echoed back in `Access-Control-Allow-Origin` with credentials enabled
- `Access-Control-Allow-Origin: null` with `Access-Control-Allow-Credentials: true` (exploitable via sandboxed iframe)
- Subdomain trust: ACAO set to a subdomain of the same root domain with credentials (XSS on subdomain enables exfiltration)
- Dangerous methods (PUT, DELETE, PATCH) allowed with wildcard or reflected origin

## Signal output

- **Title:** `DETECT: CORS Wildcard with Credentials` / `DETECT: CORS Origin Reflection with Credentials` / `DETECT: CORS Null Origin Trusted with Credentials` / `DETECT: CORS Subdomain Trust with Credentials` / `DETECT: CORS Allows Dangerous Methods with Permissive Origin`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-cors-misconfig:<host>:<slug>`

## False positive rate

**Low** — Origin reflection with credentials and null origin trust are reliably exploitable. Subdomain trust findings require an additional subdomain compromise but indicate a design weakness. Wildcard with credentials is technically invalid but still worth flagging.

## Next steps

Create a PoC HTML page on an attacker-controlled domain that makes a credentialed `fetch()` or `XMLHttpRequest` to the vulnerable endpoint. Confirm that the response data is accessible cross-origin. For null origin, use a sandboxed iframe. For subdomain trust, look for XSS on any trusted subdomain.

## Community workflow overlap

None.
