# Cookie Scope Creep Detector

**ID:** `hunt-cookie-scope-creep`
**Category:** Headers & Security Configuration
**Kind:** Passive
**Colour:** `#a855f7`

## What it detects

Identifies non-session cookies with overly broad `Domain` attributes (set on a subdomain but scoped to the parent domain) and credential storage in `localStorage`/`sessionStorage` discovered in JavaScript responses. See `skills/reverse-proxy-misconfiguration/`.

Session cookie domain scope, missing Secure/HttpOnly flags, and long expiry checks are handled by `hunt-session-cookie-analyzer`. This workflow focuses on scope creep in non-session cookies and Web Storage credential exposure.

## Detection criteria

- `Set-Cookie` with `domain=.example.com` set from `sub.example.com` for non-session cookies (session cookies are skipped)
- JavaScript responses containing `localStorage.setItem("token"...)` or `sessionStorage.setItem("auth_token"...)` patterns

## Signal output

- **Title:** `DETECT: Non-Session Cookie with Broad Domain Scope` / `DETECT: Credential Storage in localStorage`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-cookie-scope:<host>:<path>:<slug>`

## False positive rate

**Low-Medium** — Broad domain non-session cookies are common for analytics and preferences but worth flagging for cookie tossing potential. localStorage credential storage is a genuine XSS risk amplifier.

## Next steps

For broad domain cookies: enumerate sibling subdomains and test cookie tossing. For localStorage tokens: look for XSS vectors that could steal the stored credential.

## Community workflow overlap

Session cookie analysis: `hunt-session-cookie-analyzer` (domain scope, Secure/HttpOnly, long expiry, SameSite).
