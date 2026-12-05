# Account Takeover Surface

**ID:** `hunt-account-takeover-surface`
**Category:** Authentication
**Kind:** Passive
**Colour:** `#a855f7`

## What it detects

Identifies account takeover attack surface by scanning for leaked authentication tokens in API responses, exposed secret/hash fields, host header reflection on password reset flows, weak session cookie flags on auth paths, missing CSRF protection on account modification endpoints, reset parameter pollution, and invitation/account linking flows.

## Detection criteria

- Auth tokens leaked in response body (`reset_token`, `resetToken`, `passwordResetToken`, `verification_token`, `otp_code`, `verificationCode`, `resetCode`, `confirmationToken`, `magic_link_token`, `invite_token`) in JSON or HTML responses
- Secret/hash fields exposed in API responses (`password_hash`, `hashed_password`, `secret_key`, `api_secret`, `private_key`, `salt`, `totp_secret`, `recovery_codes`)
- X-Forwarded-Host header value reflected in response body on password reset paths (`/reset`, `/forgot`, `/recover`, `/password-reset`, `/forgot-password`, `/account/reset`)
- Weak auth cookie flags (missing Secure, HttpOnly, or SameSite) on authentication cookies at auth paths (`/login`, `/signin`, `/auth`, `/session`, `/token`, `/oauth`, `/sso`)
- Missing CSRF token in request body or headers on account modification endpoints (`/change-email`, `/change-password`, `/account/update`, `/account/delete`, `/password/change`, `/profile/update`, `/settings/security`)
- Duplicate `"email"` fields in password reset POST requests (parameter pollution)
- CC/BCC injection or CRLF sequences (`%0a`, `%0d`) in reset request bodies
- Invitation/account linking flows (`/invite`, `/invitation`, `/join`, `/team`, `/link-account`, `/merge-account`) with token parameters in request

## Signal output

- **Title:** `DETECT: Auth Token Leaked in Response`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-ato-surface:<host>:<path>:<slug>`

## False positive rate

Low

## Next steps

- Check if leaked tokens are accessible to other users or via IDOR
- Crack exposed password hashes offline or use API secrets for impersonation
- Test host header poisoning on password reset flows to redirect reset links
- Verify that weak cookie flags enable session hijacking via XSS or CSRF
- Exploit missing CSRF protection on account modification endpoints
- Test reset parameter pollution by sending multiple email fields or injecting CC/BCC headers
- Test invitation token reuse, brute force, and acceptance of expired tokens
