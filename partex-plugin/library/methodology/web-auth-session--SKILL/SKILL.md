---
name: web-auth-session
description: >
  Authentication and session testing for authorized web engagements: signup/login
  abuse, password reset, MFA/2FA bypass, session fixation/hijacking, cookie flags,
  JWT attacks, OAuth/OIDC and SAML/SSO misconfiguration, and non-destructive
  account-takeover proof. Triggers: auth bypass, registration abuse, password
  reset abuse, MFA bypass, session hijacking, JWT, OAuth, OIDC, SAML, SSO,
  remember me, cookie, account takeover.
version: 1.0.0
action_class: active_attack
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---
# Web Authentication & Session Testing

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

## Philosophy
Authentication bugs are state-machine bugs. Do not only test whether a bad
password is rejected; identify which server-side state says a browser is user X,
email-verified, MFA-complete, trusted, and authorized. Mutate that state safely
with tester-owned accounts and prove impact without damaging production data.
Order of operations:
1. **Map transitions** — signup, login, MFA, reset, email/phone change, invite,
   SSO link/unlink, remember-me, logout, revocation.
2. **Use account pairs** — attacker A and victim B; privileged C only if approved.
3. **Isolate the gate** — which cookie/header/token/claim actually authorizes?
4. **Prove non-destructively** — `/me`, a harmless profile field, or tester-only
   resource access beats changing real passwords or emails.
## Triggers / When to Use
- Login, signup, invite, email/phone verification, magic links, OTPs.
- Password reset, security questions, recovery codes, trusted-device flows.
- MFA/2FA/WebAuthn/passkey enrollment or challenge logic.
- Session cookies, remember-me cookies, refresh tokens, logout/revocation.
- JWTs in `Authorization`, cookies, local storage, custom headers, or URLs.
- OAuth/OIDC/social login, account linking, SAML/enterprise SSO.
- Any suspected authentication bypass, session hijack, or account takeover.
## Phase 1 — Map the Auth Surface
Capture traffic in Burp/ZAP with two test accounts and record endpoints, methods,
parameters, cookies/tokens, redirects, rate limits, CSRF, fresh-auth, MFA, and
email-ownership requirements.
```bash
# Auth-relevant headers/cookies
curl -skI https://<TARGET>/login | grep -iE 'set-cookie|location|strict|frame|content-security'
# Discover auth/SSO endpoints
katana -u https://<TARGET> -d 4 -jc -o crawl.txt
grep -Ei '/(login|logout|signup|register|reset|forgot|verify|mfa|2fa|otp|oauth|oidc|saml|sso|callback|token|jwks|well-known)' crawl.txt
# OIDC/JWKS if exposed
curl -sk https://<TARGET>/.well-known/openid-configuration | jq .
curl -sk https://<TARGET>/.well-known/jwks.json | jq .
```
Build a table: transition → request → new state → old state invalidated? → roles
that can perform it. Missing invalidation is often the bug.
## Phase 2 — Registration, Login, and Identity Abuse
### Registration / pre-hijacking
```text
# Duplicate/canonicalization variants
victim@example.com
Victim@example.com
victim+alias@gmail.com
v.ic.tim@gmail.com
victim@example.com%00
victim@example.com%20
victim@example.com@attacker.tld
victim@attacker.tld@example.com
vićtim@example.com     # Unicode normalization/confusable
# Multi-value identity fields
email=a@example.com&email=b@example.com
{"email":["a@example.com","b@example.com"]}
```
Check for username/email enumeration, disposable-email block bypasses, weak
password policy, missing verification before sensitive actions, and pre-hijack
patterns: classic account later merged with SSO, old attacker session survives
victim recovery, trojan secondary identifier, pending email change completed
later, or RP trusts unverified IdP `email` claims.
### Login response and client-side bypasses
```text
Remove CSRF token or replay account A's token in account B
Tamper 401/403 -> 200 only to see if client unlocks UI
Tamper {"success":false} -> {"success":true}
Remove/alter Origin, Referer, X-Requested-With
```
A UI-only unlock is not auth bypass unless protected server data/actions work.
Prove with an authenticated API call, not a menu screenshot.
## Phase 3 — Password Reset, Email Change, Recovery
Password reset and email-change often convert minor bugs into ATO.
```bash
# Host header poisoning for generated links
curl -sk -X POST https://<TARGET>/forgot \
  -H 'Host: attacker.example' \
  -H 'X-Forwarded-Host: attacker.example' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'email=attacker-controlled@example.com'
```
Test families:
- **Token leakage:** reset/verify token in URL Referer, third-party assets,
  analytics, logs, history, open redirects, or post-reset pages.
- **Host poisoning:** `Host`, `X-Forwarded-Host`, `Forwarded`, `X-Original-Host`,
  `Origin`, `Referer` influence absolute links.
- **Email smuggling:** `email=victim&email=attacker`, arrays, comma, pipe,
  whitespace, CRLF `cc:`/`bcc:` injection.
- **Token binding:** attacker token + victim email/user ID; token reuse after
  success; expired token accepted; reset token works for email-change or login.
- **Token quality:** timestamp/userid/email-derived, UUIDv1, short OTP; analyze
  with Burp Sequencer, do not brute force production without approval.
- **Session invalidation:** logout, reset, email change, MFA enablement, and
  recovery should revoke old sessions, refresh tokens, trusted devices, pending
  email changes, and remember-me cookies.
- **Security questions:** authenticated update must not trust client-supplied
  `username`/`user_id` to overwrite another account's recovery answers.
Proof with tester accounts: attacker-controlled link content, token reuse on your
own account, or second-account takeover without altering real users.
## Phase 4 — MFA / 2FA / OTP / Trusted Devices
```text
GET /dashboard immediately after password-only login
GET /api/me with pre-MFA cookie
POST /mfa/verify with code omitted, null, empty, array, or reused
code=000000&code=123456
{"code":["000000","123456"]}
otp=000000&one_time_code=123456
```
Checklist:
- Direct post-MFA endpoint access; Referrer spoof only as diagnostic.
- OTP disclosed in JSON/HTML/debug headers/email preview.
- OTP reused across accounts, sessions, actions, or after success.
- Rate limit absent or only cosmetic; verify with known-good OTP on own account.
- Resend resets counters, infinite regeneration, SMS/email bombing costs.
- Password reset, OAuth login, old API versions, mobile APIs, or subdomains bypass
  MFA requirements.
- Backup codes retrievable or generated without fresh auth.
- Trusted-device/remember-me cookie predictable, broad Domain, IP-spoofable via
  `X-Forwarded-For`, not device-bound, or not revoked after security changes.
- Existing sessions remain active after MFA enrollment.
Throttle on production unless OTP brute force is explicitly in scope.
## Phase 5 — Session Cookies, Fixation, Hijacking
```bash
curl -skI https://<TARGET>/login | grep -i '^set-cookie'
curl -sk -X TRACE https://<TARGET>/ -H 'Cookie: test=traceprobe'
```
Cookie checks:
- `Secure` on auth cookies; no auth over HTTP; HSTS present.
- `HttpOnly` on bearer cookies; token not mirrored in HTML/JSON/debug endpoints.
- `SameSite=Lax`/`Strict` for web sessions; `None` only with `Secure` and need.
- Prefer `__Host-` for primary session: `Secure`, `Path=/`, no `Domain`, HTTPS.
- Avoid parent-domain cookies when subdomains are less trusted.
- Reasonable expiry; remember-me tokens random, rotating, revocable, server-hashed.
- Duplicate names/path precedence/last-wins can shadow high-trust cookies.
Session tests:
- **Fixation:** set pre-login session ID, authenticate, confirm ID rotates.
- **Logout/revoke:** old cookie and refresh token fail immediately.
- **Concurrent sessions:** password/email/MFA changes revoke other sessions.
- **Hijack proof:** replay only your own cookie in a clean browser profile.
## Phase 6 — JWT Attacks
```text
# Burp search regexes
[= ]eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9._-]*
eyJ[a-zA-Z0-9_-]+?\.[a-zA-Z0-9_-]+?\.[a-zA-Z0-9_-]+
```
```bash
python3 jwt_tool.py <JWT>
python3 jwt_tool.py -M at -t https://target.example/api/me -rh 'Authorization: Bearer eyJ.TEST.SIG'
printf '%s' '<JWT>' > jwt.txt
hashcat -a 0 -m 16500 jwt.txt /path/to/wordlist.txt -r /usr/share/hashcat/rules/best64.rule
```
Manual tests:
- Flip/delete signature bytes; acceptance means no signature verification.
- `alg: none` with signature removed.
- HS256 weak secret; re-sign harmless claim changes if recovered.
- RS/ES → HS algorithm confusion using public key as HMAC secret.
- `kid` file traversal to known empty/constant files; SQL/command injection if
  `kid` indexes DB/shell (no destructive commands).
- `jku`, `jwk`, `x5u` remote key confusion: collaborator callback first; only
  host attacker JWKS/PEM in authorized lab scope.
- Embedded `jwk` accepted, self-signed key accepted, `exp`/`nbf` ignored.
- Issuer/audience/tenant/client not checked; app A token accepted by app B.
- Client-side generated JWT or secrets exposed in JS/mobile bundles.
Proof: forged tester token accesses tester-owned data or staging admin test user.
## Phase 7 — OAuth / OIDC Misconfiguration
Map authorization endpoint, token endpoint, client_id, redirect_uri, response_type,
scope, state, nonce, PKCE, and account-linking behavior.
```bash
curl -sk https://<IDP>/.well-known/openid-configuration | jq '{issuer,authorization_endpoint,token_endpoint,jwks_uri,response_types_supported}'
```
Test families:
- **Redirect URI:** require exact match. Probe arbitrary absolute URL, substring
  checks, `allowed.com.evil.tld`, `evil.tld#allowed.com`, `allowed.com@evil.tld`,
  IDN, `/oauth/../callback`, wildcard subdomains, HTTP, and open-redirect chains.
- **State CSRF:** missing, optional, static, predictable, user-supplied, not tied
  to browser session, or not validated on return; account-linking CSRF is ATO.
- **PKCE:** public/native/SPA clients should require challenge and valid verifier.
- **Code replay/binding:** short-lived, single-use, bound to client_id,
  redirect_uri, nonce, and verifier; concurrent redemption should not mint two.
- **Token leakage:** tokens/codes in URL, Referer, logs, analytics, JavaScript
  globals, localStorage/sessionStorage.
- **Client secret exposure:** mobile, desktop, SPA, Electron, or JS bundles cannot
  keep secrets; grep for `client_secret`, endpoints, Base64 JSON.
- **Scope/audience confusion:** low-priv token accepted by first-party/high-priv
  API; ID token accepted as access token.
- **Email trust:** require `email_verified=true`, issuer, and audience before
  account merge by email.
Open redirect alone is low/medium; open redirect + OAuth code/token theft is ATO.
## Phase 8 — SAML / Enterprise SSO Checks
Use SAML Raider in Burp for controlled tester-account mutation.
- ACS/entityID/destination/recipient exact match; no ACS open redirect.
- Signature required; removing Response/Assertion signatures must fail.
- Self-signed or attacker certificate must not be accepted.
- XML Signature Wrapping: signed benign assertion + unsigned malicious assertion
  must not confuse business logic.
- Validate audience, issuer, `InResponseTo`, `NotBefore`, `NotOnOrAfter`, NameID.
- Replay of same SAMLResponse should fail after first use/time window.
- XXE/XSLT transforms disabled; route parser bugs to `web-xxe-injection`.
- IdP-initiated SSO disabled or strictly trusted and RelayState-bound.
Proof only with lab/test identities unless real-user impersonation is approved.
## Exploitation Chains
- Host-header reset poisoning → token to attacker host → tester-account ATO.
- Registration pre-hijack → later SSO merge → old attacker session still valid.
- Subdomain takeover/XSS → cookie toss/fixation → session takeover.
- Open redirect on callback allowlist → OAuth code leak → token redemption.
- Weak JWT HS256 secret → forged `role=admin` → admin API access.
- Missing OAuth state → login CSRF → victim links attacker's IdP.
- SAML signature wrapping → app reads unsigned attacker assertion.
- Password reset fails to revoke sessions → old stolen session survives.
## OPSEC / Safety
- Work only within written authorization and approved accounts/tenants/IdPs.
- Do not brute-force real OTPs, passwords, reset tokens, or client secrets without
  explicit rate and volume approval.
- Avoid changing real-user passwords, emails, MFA, or IdP links; restore tester
  state immediately after proof.
- Treat cookies, JWTs, OAuth tokens, SAML assertions, and reset links as secrets;
  redact in reports and screenshots.
- Clean up pending email changes, trusted devices, test IdPs, forged cookies, and
  sessions you created.
- Collaborator/JWKS/redirect probes are visible in logs; use per-engagement infra.
## Pitfalls
1. Client-side bypass is not auth bypass unless server data/actions work.
2. One account is insufficient; most findings need attacker/victim pairs.
3. MFA status may differ from login status; test APIs with pre-MFA cookies.
4. Cookie flags reduce theft vectors; they do not prevent replay of a stolen token.
5. Decoded JWTs are normal; accepted forged/expired/wrong-audience JWTs are bugs.
6. Know whether OAuth bug is in IdP, RP/client, resource server, or linking code.
7. SAML tests false-positive if your browser already had a valid app session.
8. ATO proof can be destructive; plan rollback before mutating recovery factors.
## Deliverables / Evidence
- Auth flow map with endpoints, transitions, cookies/tokens, trust boundaries.
- Preconditions: victim interaction, same browser, email access, subdomain, token.
- Minimal HTTP requests/responses with secrets redacted.
- Before/after identity proof via `/me`, account ID, email, role, tenant, owner.
- Non-destructive impact: what control was gained and what was not changed.
- Token/cookie metadata: flags, JWT claims, expiry, issuer/audience, revocation.
- Cleanup performed: sessions revoked, test IdPs removed, emails restored.
- Remediation: exact redirects, state/nonce/PKCE, token binding, session rotation,
  cookie hardening, MFA server-side gates, SAML signature/audience/replay checks.
## Related Skills
- `web-methodology` — web mapping and routing.
- `recon-web-discovery` — crawling and fingerprinting.
- `web-access-control-idor` — post-auth object/role authorization.
- `web-xss` — token theft and account actions via script execution.
- `web-ssrf` — SSO metadata/JWKS URL fetching and callbacks.
- `web-xxe-injection` — XML parser issues in SAML/metadata.
- `web-api-graphql` — authenticated API token use and mass assignment.
- `web-injection-sqli` — auth bypass and credential/token extraction via SQLi.
