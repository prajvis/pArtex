# CSRF Surface Mapper

**ID:** `hunt-csrf-surface-mapper`
**Category:** SSRF & Request Manipulation
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies state-changing requests (POST, PUT, PATCH, DELETE) that lack CSRF token protection, with particular emphasis on endpoints where session cookies are set without SameSite attributes. Skips API-token-authenticated requests (Bearer auth), JSON content-type requests (require CORS preflight), and static asset paths. See `skills/cross-site-request-forgery/`.

## Detection criteria

- State-changing HTTP methods only: POST, PUT, PATCH, DELETE
- No CSRF token found in request headers (`X-CSRF-Token`, `X-XSRF-Token`, `X-Requested-With`) or body (`_csrf`, `csrf_token`, `authenticity_token`, `__RequestVerificationToken`, etc.)
- Higher confidence when `Set-Cookie` contains session cookies without `SameSite=Strict` or `SameSite=Lax`
- Skipped: `Authorization: Bearer` requests, `Content-Type: application/json` requests, static asset paths
- Absence of `Origin`/`Referer` headers noted as additional risk factor

## Signal output

- **Title:** `DETECT: CSRF Surface (METHOD /path)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-csrf-surface:<host>:<method>:<path>`

## False positive rate

**Medium** — Some state-changing endpoints may rely on non-standard CSRF protections (custom headers, double-submit cookies not detected by name). Modern browsers default to `SameSite=Lax` which mitigates many CSRF scenarios, but cross-site POST from top-level navigations can still bypass Lax.

## Next steps

Create a CSRF PoC HTML form that submits a cross-origin request to the identified endpoint. Test with an authenticated browser session. Check if the action completes successfully. For SameSite=Lax, test via top-level navigation (form submission from a new page, not XHR).

## Community workflow overlap

None.
