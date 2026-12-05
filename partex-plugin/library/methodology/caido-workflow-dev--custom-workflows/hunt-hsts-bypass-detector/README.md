# HSTS Bypass Detector

**ID:** `hunt-hsts-bypass-detector`
**Category:** Headers & Security Configuration
**Kind:** Passive
**Colour:** `#6b7280`

## What it detects

Identifies HTTPS responses with missing or weak HTTP Strict Transport Security (HSTS) headers that leave the application vulnerable to SSL stripping attacks. Checks for absent `Strict-Transport-Security` headers, short `max-age` values (less than 1 year), and missing `includeSubDomains` directive. See `skills/reverse-proxy-misconfiguration/`.

## Detection criteria

- HTTPS responses (2xx/3xx) with no `Strict-Transport-Security` header
- `max-age=0` (effectively disables HSTS)
- `max-age` less than 31536000 (1 year) — insufficient for HSTS preload
- Missing `includeSubDomains` directive — subdomains left unprotected

## Signal output

- **Title:** `DETECT: Missing HSTS Header` / `DETECT: Weak HSTS Configuration`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-hsts-bypass:<host>:<slug>`

## False positive rate

**Low** — Missing or weak HSTS is always a real configuration issue. However, some internal applications or development environments intentionally omit HSTS. The significance depends on whether the application handles sensitive data.

## Next steps

Verify the domain is not on the HSTS preload list (hstspreload.org). Test SSL stripping with tools like sslstrip. Check if subdomains serve content over plain HTTP. Recommend setting `max-age=31536000; includeSubDomains; preload`.

## Community workflow overlap

None — no community workflow covers HSTS analysis.
