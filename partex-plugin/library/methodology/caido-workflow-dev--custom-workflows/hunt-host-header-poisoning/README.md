# Host Header Poisoning Reflection

**ID:** `hunt-host-header-poisoning`
**Category:** SSRF & Request Manipulation
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies when the Host header, X-Forwarded-Host, or X-Host values are reflected in the response body within exploitable HTML contexts such as `href` attributes, `src` attributes, canonical links, `og:url` meta tags, form actions, JSON base URLs, and password reset/verification links. Unlike the community hostname-in-response workflow which detects any host reflection, this focuses on contexts where reflection leads to exploitable vulnerabilities. See `skills/host-header-attacks/`.

## Detection criteria

- `Host`, `X-Forwarded-Host`, `X-Host` header values checked against response body
- Reflection detected in exploitable contexts only:
  - `href="...host..."` or `src="...host..."` attributes
  - `<link rel="canonical" href="...host...">`
  - `<meta property="og:url" content="...host...">`
  - `action="...host..."` form actions
  - `"base_url":"...host..."` or `"baseUrl":"...host..."` in JSON
  - Password reset/verification link patterns containing the host
- Port numbers stripped for matching accuracy

## Signal output

- **Title:** `DETECT: Host Header Reflected in Exploitable Context (<header-name>)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-host-header-poison:<host>:<path>:<slug>`

## False positive rate

**Low-Medium** — Reflection in canonical links, form actions, and password reset links is a strong signal. Reflection in generic href/src attributes may be legitimate but still worth investigating for cache poisoning scenarios.

## Next steps

Send a request with a modified Host header (e.g., `evil.com`) and check if the injected value appears in the response. Test for password reset poisoning by triggering a reset with a modified Host header. Combine with cache poisoning testing if the response is cacheable.

## Community workflow overlap

**hostname-in-response** — The community workflow detects any host header reflection in the response body. This workflow extends that by specifically checking for reflection in exploitable HTML contexts (canonical links, form actions, og:url, password reset links) where the reflection creates actionable attack vectors.
