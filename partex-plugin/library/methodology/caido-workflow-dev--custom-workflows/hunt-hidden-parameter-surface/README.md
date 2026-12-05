# Hidden Parameter Surface

**ID:** `hunt-hidden-parameter-surface`
**Category:** Request Manipulation
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies hidden parameter discovery opportunities by detecting parameter validation error messages, debug/admin parameters in query strings, and active method dispatchers that reject non-standard HTTP methods. These signals indicate undocumented parameters and access control bypass vectors.

## Detection criteria

- Response body containing parameter validation messages: `unknown parameter`, `invalid parameter`, `unexpected parameter`, `unexpected field`, `unrecognized field`, `parameter is not allowed`, `unknown field`, `invalid field`, `not a valid parameter`, `unrecognized parameter`, `not a recognized parameter`
- Query string containing debug/admin parameters: `debug`, `admin`, `test`, `verbose`, `internal`, `dev`, `staging`
- 405 Method Not Allowed responses to non-standard HTTP methods (anything other than GET, POST, HEAD, OPTIONS)

## Signal output

- **Title:** `DETECT: Unknown Parameter Error Response`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-hidden-param:<host>:<path>:<slug>`

## False positive rate

Low

## Next steps

- Fuzz endpoints with common hidden parameter wordlists (debug, admin, verbose, internal, role, id, secret)
- Probe the method dispatcher with PUT, DELETE, PATCH, TRACE, CONNECT to identify supported operations
- See `hunt-verb-tampering-surface` for URL/method override header detection
