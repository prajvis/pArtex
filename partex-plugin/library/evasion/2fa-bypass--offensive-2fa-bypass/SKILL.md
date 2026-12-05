---
name: offensive-2fa-bypass
description: "Two-factor / MFA / OTP bypass methodology: direct post-2FA endpoint access, OTP reuse and cross-account tokens, response/session swap, password-reset 2FA skip, rate-limit and race brute force, remember-me cookie prediction, backup-code IDOR, CSRF disable-2FA, and legacy API/subdomain gaps. Use when login requires a second factor (TOTP, SMS, email OTP, push). Chain with offensive-account-takeover, offensive-rate-limit-bypass, and offensive-oauth (ROPC / IdP compromise)."
---

# 2FA / MFA / OTP Bypass — Offensive Testing Methodology

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

Second factor is only as strong as **where** it is enforced. Most bypasses skip the check, reuse a code, or mint a full session via reset/OAuth without MFA.

## Quick Workflow

1. Map login → 2FA challenge → post-2FA landing (and mobile/API twins)
2. Try direct access to post-2FA URLs; spoof `Referer` from the 2FA page
3. Test OTP: reuse, cross-account, leak in response, race, brute (+ rate-limit skill)
4. Test reset / OAuth / magic-link paths that issue sessions without 2FA
5. Test disable-2FA CSRF/clickjacking, backup codes, remember-me device tokens

---

## Skip & session tricks

| Technique | Test |
|-----------|------|
| Direct endpoint | Hit `/dashboard`, `/home`, `/api/me` after password-only step |
| Referer spoof | `Referer: https://app/2fa` while skipping verify |
| Session swap | Complete 2FA on attacker session; continue victim flow cookies |
| Stale pre-2FA session | Enable 2FA but old sessions stay valid |
| Legacy surface | `/v1/` APIs, old subdomains without MFA |

---

## OTP / token abuse

- **Reuse** previously used OTP on same or other account
- **Cross-account**: generate OTP on your account; submit on victim flow
- **Leaked OTP**: check JSON/HTML/SMS-gateway debug in responses
- **Email verify link** as post-auth entry (skips 2FA cookie binding)
- **Backup codes**: IDOR/list on enable; CORS/XSS to exfil immediately after enroll
- **Construction errors**: OTP derived from attacker-known inputs (timestamp + shared secret in JS, etc.)

```http
POST /api/2fa/verify
{"otp":"123456"}
# After "rate limited" 401s, still try the real code — some apps return 200 for valid OTP anyway
```

---

## Brute force & races

- No / weak rate limit → Intruder/Turbo on 6-digit space (respect engagement rules)
- Resend OTP **resets** attempt counter
- Client-only throttles → replay from another IP / remove JS checks
- Internal actions (change email) lack limits while login is limited
- Infinite regenerate + small OTP space → rotate and retry small set
- Parallel submit race on verify endpoint (`offensive-race-condition`)
- Decoy traffic to confuse naive rate limiters

→ Detailed throttle evasion: `offensive-rate-limit-bypass`.

---

## Reset / OAuth / remember-me

- Password reset logs user in **without** 2FA; or reset **disables** 2FA
- Same reset link multi-use
- Compromise Google/IdP session → OAuth login bypasses app MFA (`offensive-oauth`)
- ROPC / password grant returns API token skipping 2FA
- Remember-me: predictable cookie; `X-Forwarded-For` IP binding bypass

---

## CSRF / UI redress

- CSRF or clickjacking on **disable 2FA** / regenerate backup codes
- See `offensive-csrf`, `offensive-clickjacking`

---

## Info disclosure

Phone/email partials on 2FA page aiding social engineering; verbose OTP error oracles (`invalid` vs `expired`).

---

## Detection / Defender View

- Enforce 2FA server-side on every privileged route; bind step-up to session
- Invalidate sessions on MFA enable; require MFA after reset
- Rate-limit verify **and** resend globally; constant-time generic errors
- Treat backup codes as secrets; require re-auth to view/disable MFA

---

## Engagement Cheatsheet

```text
1) Password OK → skip to app root / API with Referer spoof
2) OTP reuse + response leak + rate-limit 200-on-valid
3) Reset/OAuth session without MFA
4) CSRF disable-2FA + backup code IDOR
5) Legacy /v1 and remember-me cookie
```

---

## Key References

- HackTricks: [2FA/MFA/OTP Bypass](https://book.hacktricks.wiki/en/pentesting-web/2fa-bypass.html)
- Related: `offensive-account-takeover`, `offensive-rate-limit-bypass`, `offensive-oauth`, `offensive-csrf`, `offensive-auth-bypass`
