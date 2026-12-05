# Clickjacking Surface Detector

**ID:** `hunt-clickjacking-surface`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#6b7280`

## What it detects

Identifies HTML responses that lack both `X-Frame-Options` and `Content-Security-Policy: frame-ancestors` directives, leaving pages vulnerable to clickjacking attacks. Applies elevated confidence when the page appears authenticated, detected by the presence of session cookies in the request (PHPSESSID, JSESSIONID, ASP.NET_SessionId, connect.sid, etc.) or session-like `Set-Cookie` headers in the response. References `skills/clickjacking/`.

## Detection criteria

- **Status code:** Only HTTP 200 responses (no error pages)
- **Content type:** Only `text/html` responses
- **Body size guard:** Skips responses larger than 500KB
- **X-Frame-Options:** Checks for any value (DENY, SAMEORIGIN, ALLOW-FROM)
- **CSP frame-ancestors:** Checks for `frame-ancestors` directive in `Content-Security-Policy` header
- **Authentication signal:** Checks request `Cookie` header and response `Set-Cookie` header for session-like cookie names (PHPSESSID, JSESSIONID, ASP.NET_SessionId, connect.sid, session_id, laravel_session, auth_token, etc.)
- Flags only when **both** X-Frame-Options and frame-ancestors are absent

## Signal output

- **Title:** `DETECT: Clickjacking Surface (Authenticated)` / `DETECT: Clickjacking Surface`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-clickjacking-surface:<host>:<path>`

## False positive rate

**Medium** — Many pages legitimately omit framing protections (public marketing pages, static content). Authenticated pages flagged with high confidence are more actionable since they likely contain state-changing functionality. Low-confidence findings on unauthenticated pages should be triaged for exploitable actions (forms, buttons, preference changes).

## Next steps

- Build a proof-of-concept HTML page that iframes the target URL
- Test whether state-changing actions (password change, email update, fund transfer, permission grants) can be triggered via clickjacking
- Check for JavaScript frame-busting code that may mitigate the risk (though JS-based protections are bypassable)
- Verify the page is not purely informational (clickjacking requires a meaningful action to exploit)

## Community workflow overlap

None — no community workflows specifically detect missing clickjacking protections with authenticated-page weighting.
