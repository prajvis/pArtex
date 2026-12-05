# Cookie Counterfeiting for Account Takeover

## Overview

Browser sends duplicate same-name cookies in path-specificity order (most specific first). Any subdomain can set cookies for apex domain (absent `__Host-` prefix) → attacker w/ subdomain script execution injects forged cookie server reads in preference to legitimate → session fixation, privilege escalation, or ATO.

## Indicators of Vulnerability

- Session or role cookies lack `__Host-` prefix — subdomains can set them for apex domain
- Server uses first of duplicate same-name cookies (not rejecting duplicates)
- Any subdomain carries XSS, dangling DNS, or header reflection — cookie injection gadget
- App reads cookie values for authorization decisions without server-side binding
- Session tokens not bound to server-side record — forged token "upgrades" after victim logs in

## Exploitation Methodology

### Pattern 1: Secret Skimming

1. Obtain script execution on any subdomain (`sub.target.example.com`).
2. Set same-name cookie at more specific path than legitimate cookie:
   ```javascript
   document.cookie = "session=ATTACKER_CONTROLLED_VALUE; path=/payment; domain=.target.example.com";
   ```
3. Victim navigates to `/payment/checkout` → browser sends attacker's `/payment`-path cookie first.
4. Server uses first occurrence → attacker's value processed.

### Pattern 2: Privilege Hijacking

1. Identify cookie carrying auth state (`role`, `isPremium`, `isAdmin`).
2. From subdomain gadget, set cookie with desired value at matching path:
   ```javascript
   document.cookie = "role=admin; path=/admin; domain=.target.example.com";
   document.cookie = "isPremium=true; path=/; domain=.target.example.com";
   ```
3. Victim visits `/admin/dashboard` → injected `role=admin` sent first → server grants admin access.

### Pattern 3: Session Fixation via Cookie Injection

1. Obtain valid unauthenticated session token from target.
2. Use subdomain gadget to set this token as victim's session cookie.
3. Victim authenticates → server upgrades existing (attacker-known) token to authenticated session.
4. Attacker reuses same token.

### Attacker Gadgets

| Gadget type | Requirement |
|-------------|-------------|
| Subdomain XSS | Stored or reflected XSS on any subdomain |
| Subdomain takeover | Dangling DNS pointing to attacker-controlled host |
| Header reflection | Server reflects request header into `Set-Cookie` |
| Self-XSS escalated via Login CSRF | Social engineering required |

## Example Requests and Responses

```http
# Victim request after injection — browser sends both cookies
GET /payment/checkout HTTP/1.1
Host: target.example.com
Cookie: session=ATTACKER_CONTROLLED_VALUE; session=VICTIM_REAL_SESSION
# More-specific path cookie appears first; if server uses first occurrence → attacker's value processed

HTTP/1.1 200 OK
X-User-Id: attacker_user_id
```

```http
# Testing duplicate cookie handling in Caido
GET /api/user/profile HTTP/1.1
Host: target.example.com
Cookie: session=LEGITIMATE_TOKEN; session=ATTACKER_TOKEN
# Observe which session identity response reflects
```

```javascript
// Full injection payload from subdomain XSS gadget
// Executed on sub.target.example.com

document.cookie = "session=KNOWN_ATTACKER_TOKEN; path=/account; domain=.target.example.com; SameSite=None; Secure";
document.cookie = "role=admin; path=/admin; domain=.target.example.com";
window.location = "https://target.example.com/admin/dashboard";
```

## Validation and Impact Demonstration

**CONFIRM:** Send `Cookie: session=A; session=B` — if server uses `A`, counterfeiting condition met.
**EXPLOIT:** Inject cookie with attacker value at more specific path. Navigate to path, confirm server processes injected value.
**POC:** Capture injection script, HTTP request w/ both cookies, server response showing unauthorized action.

## Key Takeaways

- `__Host-` cookie prefix strongest defence: restricts cookie to exact host, requires `Secure`, forces `path=/` — subdomains cannot set or override it.
- Session tokens must be bound to server-side records; unknown token should be rejected immediately.
- Any XSS on any subdomain of target domain = potential cookie injection gadget — subdomain XSS not automatically low severity.
- Testing requires explicitly checking whether server uses first or last duplicate same-name cookie.
- Subdomain takeovers and header injection are equally valid gadgets with commensurate severity.
