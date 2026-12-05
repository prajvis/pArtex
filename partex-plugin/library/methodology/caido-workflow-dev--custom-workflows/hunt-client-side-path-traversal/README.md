# Client-Side Path Traversal

**ID:** `hunt-client-side-path-traversal`
**Category:** File Handling
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies client-side path traversal (CSPT) attack surface where SPA JavaScript constructs API request paths using attacker-controllable input. The workflow flags traversal sequences already present in request paths, authenticated SPA API calls where path segments may be user-controlled, dynamic API path segments containing IDs that could be replaced with traversal payloads, and state-changing authenticated requests sent to traversed paths.

## Detection criteria

- Path traversal sequences in the request URL: `../`, `..\`, `%2e%2e%2f`, `%2e%2e%5c`, `%252e%252e%252f` (double-encoded), `%c0%ae%c0%ae` (overlong UTF-8), `..%2f`, `%2e./`
- API paths (`/api/`) with authentication headers present (`X-Xsrf-Token`, `X-Csrf-Token`, `Authorization`)
- Dynamic path segments in authenticated API calls matching UUID or numeric ID patterns (e.g., `/api/v1/<id>/action`)
- State-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) with auth tokens and traversal sequences in the path simultaneously

## Signal output

- **Title:** `DETECT: Path Traversal Sequences in URL`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-client-side-path-traversal:<host>:<path>:<slug>`

## False positive rate

Medium

## Next steps

- Trace where the dynamic path segment originates in client-side code (URL hash, query parameter, postMessage)
- Inject traversal sequences via the identified input source to redirect authenticated API calls to unintended endpoints
- For state-changing requests with traversal, verify whether auth tokens are forwarded to the traversed endpoint
- Test replacing ID segments with `../admin` or `../other-endpoint` to access unauthorized resources
