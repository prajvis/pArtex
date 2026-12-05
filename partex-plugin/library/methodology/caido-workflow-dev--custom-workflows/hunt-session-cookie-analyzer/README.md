# Session Cookie Analyzer

**ID:** `hunt-session-cookie-analyzer`
**Category:** Authentication / Session Management
**Kind:** Passive
**Colour:** `#a855f7`

## What it detects

Analyzes every `Set-Cookie` response header for security attribute weaknesses on session-related and privilege-indicating cookies. Flags missing `Secure` flag on HTTPS, missing `HttpOnly`, `SameSite=None` without `Secure`, absent `SameSite` on session cookies, wildcard domain scoping, long expiry (>30 days), non-root path scoping, and sensitive role-indicating cookie names. References `skills/`.

## Detection criteria

- **Session cookie names:** `PHPSESSID`, `JSESSIONID`, `ASP.NET_SessionId`, `connect.sid`, `rack.session`, `_session`, `session_id`, `session`, `token`, `access_token`, `admin_session`, `superuser_token`, `auth_token`, `sid`, `ssid`, `csrf_token`, `_csrf`, `XSRF-TOKEN`
- **Missing Secure:** session cookie set over HTTPS without `Secure` attribute
- **Missing HttpOnly:** session cookie accessible via `document.cookie`
- **SameSite=None without Secure:** rejected by modern browsers, vulnerable in older ones
- **Missing SameSite:** session cookie with no `SameSite` attribute (older browsers default to None)
- **Wildcard domain:** `domain=.example.com` allows all subdomains to access the cookie
- **Long expiry:** `Max-Age` or `Expires` exceeding 30 days (2,592,000 seconds)
- **Non-root path:** session cookie scoped to a path other than `/`
- **Sensitive names:** cookie names containing `admin`, `superuser`, `root`, `staff`, `moderator`, `privilege`, `sudo`

## Signal output

- **Title:** `DETECT: Session Cookie Missing Secure Flag`, `DETECT: Session Cookie Missing HttpOnly`, `DETECT: SameSite=None Without Secure`, `DETECT: Session Cookie Missing SameSite`, `DETECT: Cookie Wildcard Domain`, `DETECT: Session Cookie Long Expiry`, `DETECT: Session Cookie Non-Root Path`, `DETECT: Sensitive Cookie Name`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-session-cookie-analyzer:<host>:<cookieName>:<detection-type>`

## False positive rate

**Low** — Detection is based on parsing concrete `Set-Cookie` header attributes. Only fires on cookies whose names match known session/auth patterns or contain privilege keywords. Wildcard domain detection may flag intentional cross-subdomain sharing.

## Next steps

- Verify if missing `Secure` allows cookie theft via HTTP downgrade
- Test XSS cookie exfiltration when `HttpOnly` is absent
- Check if wildcard domain cookies can be set/read from sibling subdomains
- For long-lived sessions: test stolen session replay after extended periods
- For sensitive cookie names: attempt value manipulation for privilege escalation

## Community workflow overlap

The `SameSiteFinder` community workflow catalogs `SameSite` attribute values per response. The `Cookie Reflection` community workflow detects cookie values reflected in response bodies. This workflow complements both by analyzing the security attributes that neither covers: missing `Secure`, missing `HttpOnly`, wildcard domain scoping, long expiry, non-root path, sensitive cookie names, and the specific combination of `SameSite=None` without `Secure`.
