# Session Management Failures Leading to Account Takeover

## Overview

Session management failures: app fails to enforce session lifecycle controls — invalidation on logout, TTL across all auth paths, scoping to context, revocation of parallel/alt sessions. Token user believes expired/revoked remains accepted by server → persistent attacker access.

Spans: traditional cookie sessions, long-lived remember-me, magic link/nonce sessions, cross-app shared keys, SaaS subdomain cookie scopes, API auth paths diverging from web controllers, pre-auth side-effects in third-party auth plugins.

OWASP: OTG-AUTHN-004 (Broken Authentication).

---

## Indicators of Vulnerability

- Replaying captured cookie after logout returns 200 (not redirect)
- Cookie still valid 1+ hours after logout
- Swapping cookies between accounts → cross-account auth
- Password change / "logout all" doesn't invalidate streaming/WebSocket
- Magic link/nonce URL still grants access after password change
- `remember_token` from sibling app authenticates against another sibling sharing secret
- API succeeds after inactivity timeout while page loads redirect to login
- SOAP logout endpoint accessible pre-auth, produces session side-effects
- SaaS subdomain CNAMEs share session cookies across tenant domains

---

## Variant 1: Session Not Invalidated on Server-Side Logout

Server doesn't destroy session record on logout; only clears client cookie. Attacker who captured token before logout replays for full access.

### Detection

1. Log in, intercept authenticated request in Caido. Save cookie/token.
2. Send to Replay.
3. Log out.
4. Replay old request with captured token.
5. 200 with authenticated content → not server-side invalidated.

Alt: copy authenticated cookie into 2nd browser profile — auth page loads without login redirect → session not destroyed.

### Extended Testing Checklist

- After logout, replay cookie — still works?
- Swap cookies between two accounts — cross-account succeeds?
- Test validity after password change.
- Test validity after account deletion.
- Check token entropy (weak/predictable = related finding).
- Test "remember me" tokens separately — own invalidation bugs.
- Wait 4+ hours after logout, retest.

### Impact

Full ATO via stale token. Critical.

### Remediation

- On logout, server invalidates session-side (delete from store/revoke).
- Short absolute expiry (e.g., 24h).
- Idle timeout + absolute expiry.

---

## Variant 2: Long-Lived Streaming / WebSocket Sessions Not Revoked

Real-time connections (live streams, WebSockets, SSE, background sync, downloads) may not re-check session validity post-handshake. Device-revocation/password-change doesn't terminate ongoing connection.

### Test Methodology

1. Initiate long-running operation (stream, download, WebSocket, sync).
2. In parallel session: revoke device, change password, enable MFA.
3. Check if op terminated server-side or continues.
4. Observe if client UI prompt ("Session Expired") must be dismissed before server terminates.

### Impact

Compromised device session-revoked may continue streaming live video/audio. Attacker may continue active session indefinitely after victim password change.

### Remediation

- Streaming session tokens validated against current state on each keepalive/heartbeat.
- Password change + explicit revocation immediately invalidate active streaming tokens.
- Don't rely on client-side dismissal of session-expired prompts.

---

## Variant 3: Magic Link / Nonce Sessions Survive Credential Change

Mobile-to-browser auth handoff, donation flows, "login as" admin features generate URL with nonce + user ID. URL creates session that:
- Bypasses password + 2FA
- Not bound to device/browser
- Not invalidated by password change, "logout all", 2FA changes
- Transmitted in URL query string (high leak via Referer, history, proxy logs)

### Endpoint Pattern

```
https://target.example.com/donation/login/?nonce=xxxxxx&uid={USER_ID}
```

Opening URL in any browser → automatically authenticates as user. No password/2FA.

### Exploit Steps

```
Step 1: Generate the login nonce
  1. Open the mobile app
  2. Navigate to a donation campaign (or any flow that hands off to the browser)
  3. Tap "Donate" — the app redirects to the browser with the nonce URL

Step 2: Capture and share the URL
  https://target.example.com/donation/login/?nonce=xxxxxx&uid={USER_ID}

Step 3: Use on any device
  Open the URL on any device/browser that has never been logged into the victim's account.
  Navigate to target.example.com — automatically logged in as the victim.

Step 4: Verify persistence
  Even if the victim:
    - Changes their password
    - Removes all active sessions
    - Enables/changes 2FA
  The attacker retains access via the nonce-based session.
```

### Testing Approach

1. ID flows where mobile apps hand off auth to browser via URL (deep links, donation/payment).
2. Capture full URL with all query params.
3. Test from fresh browser/device without account login.
4. After target changes password / logs out everywhere, retest.
5. Check session persists independently of main session management.

### Similar Patterns

- Magic login links not expiring on use or password change
- OAuth `code`/`token` in redirect URLs not single-use/time-limited
- Admin "impersonate user" links surviving revocation

### Impact

Permanent access. Bypasses password, 2FA, revocation.

### Remediation

- Magic link sessions invalidated on credential change.
- Nonce-based URLs single-use — invalidate nonce on first use.
- No auth tokens in URL query strings; use POST/secure redirects.

---

## Variant 4: Cross-Application Session Hijacking via Shared Secret Key

Multiple sibling apps sharing backend secret key for session signing → user's token from one app reusable on another if user IDs not globally consistent. Attacker uses own legit token against sibling where own ID collides with different victim's ID.

### Cookie Structures

**`session` cookie** (Flask signed):
```
eyJfZnJlc2giOmZhbHNlLCJfdXNlcl9pZCI6IjE3OCIsImNzcmZfdG9rZW4iOiIuLi4ifQ.SIGNATURE
```
Decoded: `{"_fresh":false,"_user_id":"178","csrf_token":"..."}`

**`remember_token` cookie** (long-lived auth):
```
178|MAC{SECRET_KEY, user_id=178}
```
Format: `<user_id>|<hex_signature_over_user_id_using_SECRET_KEY>`

### Attack

1. Auth on secondary sibling app (e.g., `app-b.target.example.com`) → obtain `remember_token` with your ID (e.g., `111`).
2. Same `SECRET_KEY` signs cookies across siblings.
3. On main app (`target.example.com`), **different user** holds ID `111`.
4. Present your `remember_token` (`111|SIG{111}`) to main app.
5. Signature valid (same secret) → main app logs you in as user ID `111`.

### Root Cause

- Shared `SECRET_KEY` across independent app contexts.
- User IDs not globally consistent — ID `111` on site A ≠ same person on site B.
- `remember_token` is `user_id|MAC(user_id)` with no app-context binding.

### Testing Methodology

1. ID sibling apps with same template/shared infra.
2. Auth on each, compare cookie formats.
3. Check if `remember_token` uses only user ID + MAC (no domain/app binding).
4. Log in to App B, extract `remember_token`, present to App A.
5. MAC verifies + ID maps to different victim → takeover complete.

### Remediation

- App-specific secret keys — never share `SECRET_KEY`.
- Bind `remember_token` to app context (include app identifier in MAC).
- Globally unique user IDs (UUIDs) vs sequential per-app integers.

---

## Variant 5: SaaS Subdomain Cookie Scope Reuse

SaaS platforms allowing custom domains (CNAMEd to provider) share session cookies between SaaS app domain + customer's custom domain. Attacker registers free trial → copies own cookie to customer's custom domain → authenticated access under customer's domain.

### Exploitation

1. Register free trial on SaaS.
2. Log in at `app.saas.example.com`, copy cookie.
3. Visit `dashboard.target.example.com`, DevTools → Application → Cookies.
4. Change cookie domain to `dashboard.target.example.com`, set same value.
5. Reload — auth as yourself, but under victim's domain.

### Impact Possibilities

- Host malicious content under victim domain (phishing, brand damage)
- Open redirect via victim domain (CSP/SameSite bypass chaining)
- Stored XSS if SaaS allows JS-injectable content
- Credential phishing via custom forms under victim's trusted domain
- Clickjacking if no `X-Frame-Options`

### How to Find

1. Enumerate subdomains of bug bounty targets.
2. Check CNAMEs: `dig +short subdomain.target.example.com`
3. ID third-party SaaS CNAMEs (Geckoboard, Sendgrid, HubSpot, Mailchimp).
4. Check if SaaS allows public free trial.

### Remediation

- Scope cookies strictly to issuing domain (no wildcard).
- Tenant isolation at auth layer — tenant A's session not valid for tenant B's custom domain.

---

## Variant 6: API Authentication Path Skips Session TTL Validation

Apps bolting on new API framework (e.g., Grape) alongside existing controller auth often mirror auth logic but omit optional controls like session inactivity TTL. Cookie accepted by API long after rejected by web controller. Reference: CVE-2017-11667.

### Architecture

App (Rails monolith) has two auth paths:
1. **Regular controllers**: `before_actions` to auth + check TTL each request.
2. **API (Grape-based)**: separate Warden auth scheme mirroring regular but missing optional TTL check.

When session expired due to inactivity:
- Regular pages redirect to `/login`, invalidate session.
- API requests accept expired session, return 200.

### Exploit

#### Step 2: Use Session for API After Expiry

After inactivity timeout:

```http
GET /api/v3/work_packages HTTP/1.1
Host: target.example.com
Cookie: _open_project_session=<STOLEN_SESSION>
```

Request succeeds despite past TTL.

### Reconnaissance

```bash
# Check for session expiry configuration in admin panel
# Test if API requests succeed after the configured inactivity timeout

# Compare behavior:
# 1. Let session expire by waiting past TTL
# 2. Try loading a regular page (should redirect to /login)
# 3. Try an API endpoint with the same cookie (should also fail, but may not)
```

### Remediation

- All auth paths (web, API, background jobs) enforce same TTL + invalidation.
- Don't duplicate auth middleware — share single canonical impl.

---

## Variant 7: Pre-Auth Session Hijack via LTI / Shibboleth Logout Side-Effect

### Sub-variant A: Moodle Shibboleth `session_decode()` Side Effect (Pre-Auth)

`logout_db_session()`, triggered via SOAP logout `/auth/shibboleth/logout.php`, iterates active sessions calling PHP's `session_decode()`. `session_decode()` populates `$_SESSION` superglobal — after loop, `$_SESSION` remains populated with **last** session's data. Attacker's PHP cookie now associated with that user's data. Page refresh → logs in as that user.

#### Step 1: Send SOAP Logout Request

```http
POST /auth/shibboleth/logout.php HTTP/1.1
Host: moodle.target.example.com
Content-Type: text/xml
Cookie: MoodleSession=<attacker_session>

<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <LogoutNotification>
      <SessionID>nonexistent-session-id</SessionID>
    </LogoutNotification>
  </soap:Body>
</soap:Envelope>
```

Non-matching `SessionID` ensures no sessions killed but iteration occurs → `$_SESSION` populated with last user's data.

#### Step 2: Refresh Page

```http
GET /my/ HTTP/1.1
Host: moodle.target.example.com
Cookie: MoodleSession=<attacker_session>
```

Logged in as last user in iteration — typically recently active.

#### Reconnaissance

```bash
# Check if Shibboleth auth plugin is enabled
curl -s "https://moodle.target.example.com/auth/shibboleth/logout.php" -o /dev/null -w "%{http_code}"

# Check Moodle version
curl -s "https://moodle.target.example.com/" | grep -o "Moodle [0-9.]*"
```

#### Notes

- Pre-auth — no creds needed.
- Hijacked session semi-random (last in iteration), not targeted user.
- Shibboleth plugin must be enabled; SOAP endpoint accessible without auth.

### Sub-variant B: LTI Cached SSO Login Links (CWE-525)

SSO login links as GET → stored in browser history + proxy caches. Valid 1+ hour after logout. Attacker accesses victim's browser, finds link in history, re-authenticates as victim without creds.

CVSS: 4.5 (Medium) — CWE-525.

### Sub-variant C: LTI Signature Bypass via Client-Supplied `signatureVerified` (CWE-347)

LTI launch returns hidden form POST with `signatureVerified` field. Server doesn't validate signature server-side — trusts client boolean.

**Attack steps:**
1. Intercept LTI launch (Caido).
2. Find `signatureVerified=false`.
3. Modify to `signatureVerified=true`.
4. Forward.
5. Server accepts LTI context as authentic → assume target user's session.

CVSS: 6.5 (Medium) — CWE-347.

### LTI Testing Checklist

- [ ] Intercept LTI launch in Caido
- [ ] Look for `signatureVerified`, `authenticated`, `valid`, `authorized` booleans
- [ ] Set them `true` when `false`
- [ ] Check if SSO/launch links use GET (cacheable) vs POST
- [ ] Test link validity after logout — tokens invalidated?
- [ ] Verify OAuth/LTI signature validated server-side, not client flag
- [ ] Test replay protection: nonces validated? Launch params replayable?
- [ ] Test param tampering: `user_id`, `roles`, `lis_person_*` modifiable in transit?

---

## Validation and Impact Demonstration

### Confirming Server-Side Invalidation Failure

```http
# Step 1: Capture this request while authenticated
GET /api/account/profile HTTP/1.1
Host: target.example.com
Cookie: session=<CAPTURED_VALUE>

# Step 2: Logout

# Step 3: Replay in Caido Replay with the captured cookie
# Expected: 302 redirect to /login
# Vulnerable: 200 OK with account data
```

### Confirming API TTL Divergence

```bash
# 1. Log in, capture session cookie
# 2. Wait for the configured inactivity timeout (e.g., 15 minutes)
# 3. Test web page (should redirect to login)
curl -b "session=<VALUE>" https://target.example.com/dashboard
# 4. Test API endpoint (should also redirect, but may not)
curl -b "session=<VALUE>" https://target.example.com/api/v3/resources
```

### Confirming Magic Link Persistence

```
1. Generate magic link / nonce URL
2. Open in fresh private browser window — verify auth
3. Change account password from another session
4. Reopen magic link URL in a new private browser window
5. If still authenticated: magic link session not invalidated by password change
6. Trigger "logout all sessions" — retest
7. If still authenticated: magic link session not invalidated by revocation
```

---

## Key Takeaways

1. **Server-side invalidation required.** Clearing client cookie insufficient. Server must delete/revoke session record.

2. **All auth paths enforce same controls.** API frameworks, GraphQL resolvers, WebSocket handlers commonly re-implement auth but omit TTL → divergent behavior.

3. **Long-running connections need periodic re-validation.** Streaming sessions check validity on each heartbeat.

4. **Magic link/nonce sessions are parallel sessions.** Must obey same lifecycle rules: invalidated on password change, revocation, first use.

5. **Shared secret keys → cross-app session portability.** `<user_id>|MAC(user_id)` has no app-context binding. Sequential integer IDs make collisions likely.

6. **SaaS CNAMEs introduce cookie scope confusion.** Tenant isolation at auth layer, not cookie domain.

7. **Client-supplied auth state untrusted.** `signatureVerified=true` must be computed server-side.

8. **Side-effect APIs are pre-auth attack surfaces.** Audit any pre-auth endpoint reading session store.

---

## Variant 8: Credentials Stored in Cookie (Base64) → XSS ATO Chain

**Vulnerability:** App stores username + password in cookie as double-base64. XSS on same domain → full credential extraction.

### Cookie Structure

Cookie value is base64 of base64 of `{"username":"...", "password":"..."}`. Decode once → another base64 string; decode again → plaintext creds.

### Exploit Chain

1. ID credential cookie by decoding opaque values in Caido.
2. Exploit stored XSS on same domain.
3. XSS payload reads cookie, exfiltrates to attacker.
4. Decode cookie → plaintext creds → ATO.

### Detection

```bash
# Decode a suspicious cookie value in Caido's decoder or command line:
echo "COOKIE_VALUE" | base64 -d | base64 -d
# If the output contains recognisable fields (username, password, email), credentials are stored in the cookie.
```

### Testing Checklist

- [ ] Decode all session/auth cookies — look for JSON with creds
- [ ] Check for XSS on same domain to chain cookie exfiltration
- [ ] Verify cookie lacks `HttpOnly` (required for JS access)
- [ ] Test if decoded creds work for direct login
