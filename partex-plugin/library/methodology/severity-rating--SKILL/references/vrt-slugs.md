# VRT Slug Taxonomy — Canonical Closed Enum

Bugcrowd VRT entries normalized as kebab-case `<top>.<sub>[.<leaf>]` paths. Authoritative machine-readable list: `scripts/lib/vrt-slugs.json`. Source upstream: <https://github.com/bugcrowd/vulnerability-rating-taxonomy/blob/master/vulnerability-rating-taxonomy.json>.

## Use

- `finding-handoff` skill Step 2: writes `**Vuln Class:** <slug>` into FINDING-*.md.
- `finding-fingerprint.py` validates `vuln_class` arg against this list. Unknown slug → ABORT.
- `finding-discord-enforcer.py` hook extracts `Vuln Class` field via regex.

## Picking a Slug

1. Find closest VRT taxonomy entry from `vrt-taxonomy.md`.
2. Convert path to kebab-case (lowercase, spaces → hyphens, ampersand-or-and → `and`, parens/punctuation dropped).
3. If exact leaf undefined, use `<top>.<sub>.unspecified` or `<top>.unspecified`.
4. If no VRT category matches at all, use `other.unspecified` — flag for review.

## Categories (top-level keys)

- `server-security-misconfiguration` — DNS, CORS, banner disclosure, default creds, missing rate limits
- `server-side-injection` — SQLi, RCE, SSRF, SSTI, command injection, LFI/RFI, XXE
- `broken-authentication-and-session-management` — auth bypass, 2FA bypass, session fixation, ATO
- `broken-access-control` — IDOR, mass assignment, unauthorized functionality access
- `cross-site-scripting` — stored, reflected, DOM, universal
- `cross-site-request-forgery` — app-wide, action-specific, auth CSRF
- `sensitive-data-exposure` — token leakage, hardcoded secrets, PII disclosure
- `cryptographic-issues` — weak crypto, low entropy, cleartext storage
- `client-side-injection` — CSV injection, prototype pollution, binary planting
- `external-behavior` — cookie flag issues, weak CSP, missing security headers
- `broken-cryptography` — weak TLS, broken primitives
- `broken-link-hijacking` — unmaintained CDN refs, abandoned subdomains
- `using-components-with-known-vulnerabilities` — vulnerable dependencies
- `application-level-denial-of-service` — resource exhaustion, app crash
- `privacy-concerns` — unnecessary data collection
- `subdomain-takeover` — DNS dangling pointer
- `ai-application-security` — prompt injection, model extraction, training poisoning
- `mobile-security-misconfiguration` — tapjacking, insecure storage, cleartext
- `network-security-misconfiguration` — telnet, FTP, weak SSH
- `automotive-security-misconfiguration` — CAN injection, infotainment RCE
- `insufficient-security-configurability` — password policy bypass
- `other` — fallback when nothing matches

## Examples

| Finding | Slug |
|---|---|
| IDOR returning victim's PII via numeric ID | `broken-access-control.idor.read` |
| Stored XSS in profile bio, unprivileged → admin | `cross-site-scripting.stored.no-privilege-to-privileged-user` |
| SSRF reading AWS IMDS | `server-side-injection.server-side-request-forgery.internal-high-impact` |
| Subdomain takeover on `cdn.target.com` (active) | `subdomain-takeover.high-impact` |
| Account takeover via OAuth chain | `broken-authentication-and-session-management.account-takeover` |
| Indirect prompt injection from email body | `ai-application-security.prompt-injection.indirect` |
| Missing CSP header (no XSS demonstrated) | `external-behavior.browser-feature.weak-csp-header` |

## Updating the List

When new VRT entries added upstream:

1. Pull latest `vulnerability-rating-taxonomy.json` from Bugcrowd repo.
2. Re-derive kebab-case paths.
3. Append to `scripts/lib/vrt-slugs.json` `slugs` array. Bump `version` field.
4. Do NOT remove existing slugs — historical fingerprints reference them. Mark deprecated entries in a `deprecated` array if needed.
