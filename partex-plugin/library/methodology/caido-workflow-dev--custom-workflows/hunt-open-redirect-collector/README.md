# Open Redirect Collector

**ID:** `hunt-open-redirect-collector`
**Category:** SSRF & Request Manipulation
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies redirect responses where the target host differs from the request host, including HTTP 3xx redirects, meta refresh tags, and JavaScript-based redirects (`location.href`, `location.replace`, `location.assign`, `window.location`) pointing to external domains. Legitimate redirect targets (Google, Facebook, Microsoft auth, AWS) are excluded. See `skills/open-redirect/`.

## Detection criteria

- 301/302/303/307/308 responses where `Location` header host differs from request host
- `Location` starting with `//` (protocol-relative redirect to external domain)
- Meta refresh tags (`<meta http-equiv="refresh" content="...url=http...">`) with external URL
- JavaScript redirects (`location.href=`, `location.replace(`, `location.assign(`, `window.location=`) containing external URLs
- Known legitimate redirect targets (google.com, facebook.com, login.microsoftonline.com, etc.) are skipped

## Signal output

- **Title:** `DETECT: External Redirect` / `DETECT: Protocol-Relative Open Redirect` / `DETECT: Meta Refresh Redirect to External Domain` / `DETECT: JavaScript Redirect to External Domain`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-open-redirect:<host>:<path>:<slug>`

## False positive rate

**Medium** — External redirects are common in legitimate flows (OAuth, SSO, third-party integrations). Protocol-relative redirects and JS-based redirects to external domains with user-controllable parameters are stronger signals.

## Next steps

Test by modifying redirect parameter values to an attacker-controlled domain. Try bypass techniques: `//evil.com`, `https://evil.com@legitimate.com`, URL-encoded characters, and double-encoding. Check if the redirect is used in sensitive flows (login, OAuth, password reset).

## Community workflow overlap

None.
