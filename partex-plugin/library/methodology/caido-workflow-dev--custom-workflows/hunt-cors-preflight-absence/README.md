# CORS Preflight Absence

**ID:** `hunt-cors-preflight-absence`
**Category:** SSRF & Request Manipulation
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Flags when `Access-Control-Allow-Methods` includes dangerous HTTP methods (PUT, DELETE, PATCH, TRACE) combined with a permissive origin policy, sensitive allowed headers, or credentials enabled. This combination enables cross-origin state-changing attacks. See `skills/cors-misconfiguration/`.

## Detection criteria

- `Access-Control-Allow-Methods` includes PUT, DELETE, PATCH, TRACE, or CONNECT
- Combined with `Access-Control-Allow-Origin: *` or reflected origin
- `Access-Control-Allow-Headers` includes sensitive headers (Authorization, X-API-Key)
- `Access-Control-Allow-Credentials: true` with dangerous methods (highest risk)

## Signal output

- **Title:** `DETECT: CORS Dangerous Methods with Permissive Origin` / `DETECT: CORS Allows Sensitive Headers Cross-Origin` / `DETECT: CORS Credentialed Dangerous Methods`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-cors-preflight:<host>:<path>:<slug>`

## False positive rate

**Low** -- The combination of dangerous methods with permissive origin is a clear misconfiguration. Credentials with dangerous methods is a confirmed high-risk finding.

## Next steps

Send a preflight OPTIONS request and verify the server enforces proper preflight checks. Test cross-origin PUT/DELETE/PATCH requests from an attacker-controlled page to confirm exploitability.

## Community workflow overlap

Complements `hunt-cors-misconfiguration` which focuses on origin trust issues.
