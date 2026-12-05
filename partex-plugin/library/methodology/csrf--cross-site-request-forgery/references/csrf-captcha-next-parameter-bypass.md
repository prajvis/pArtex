# CSRF via Unprotected `next` Parameter in Multi-Step Flows

Multi-step flows (captcha verification, login challenges, email confirmation) redirect to subsequent action using `next`, `redirect`, or `callback` URL parameter. When server derives POST action URL from this parameter without validating CSRF intent against destination, attacker can point `next` at any sensitive endpoint. Victim's click through legitimate challenge page results in forged state-changing request with their authenticated session and valid CSRF token.

## Indicators

- Challenge or captcha page derives its form `action` from URL parameter (`next=`, `redirect=`, `return_to=`, `callback=`)
- Changing `next` parameter value alters destination of form submission
- CSRF token embedded in challenge form is not bound to intended destination endpoint
- Any authenticated POST endpoint reachable as resolved `next` target

## Exploitation Methodology

1. Identify multi-step flow with `next` parameter determining form's POST destination.
2. Replace `next` with sensitive API endpoint (e.g., `/api/account/email/update`).
3. Reload challenge page — confirm form `action` now points to attacker-chosen endpoint.
4. Verify CSRF token remains valid (issued for session, not bound to original endpoint).
5. Deliver crafted URL to victim. When victim completes challenge and clicks "Continue", POST sent to attacker-chosen endpoint with their session cookies and valid anti-CSRF token.

## Example Requests

### Step 1 — Normal challenge flow

```
GET /sms/captcha/?next=/account/settings HTTP/1.1
```

Response renders captcha form with:
```html
<form method="POST" action="/account/settings">
  <input type="hidden" name="csrf_token" value="aB3xQ...valid_token...">
  <input type="hidden" name="next" value="/account/settings">
  <button type="submit">Continue</button>
</form>
```

### Step 2 — Substitute sensitive endpoint

```
GET /sms/captcha/?next=/api/account/email/add HTTP/1.1
```

Response now renders:
```html
<form method="POST" action="/api/account/email/add">
  <input type="hidden" name="csrf_token" value="aB3xQ...valid_token...">
  <input type="hidden" name="next" value="/api/account/email/add">
  <button type="submit">Continue</button>
</form>
```

### Attacker-controlled POST target examples

- `next=/api/graphql` — execute arbitrary GraphQL mutations
- `next=/account/email/add` — add attacker-controlled email
- `next=/settings/security/mfa/disable` — disable MFA
- `next=/admin/users/delete` — delete user accounts (if admin session is victim)

## Key Takeaways

- CSRF protection passes because token is legitimate — vulnerability is token not bound to specific destination endpoint, only to session.
- Any parameter controlling form's `action` URL without destination validation = potential CSRF amplifier.
- Generalize test to: `next=`, `redirect=`, `return_to=`, `callback=`, `goto=`, `url=`, `target=` in challenge and login flows.
- **Severity: P2** — account takeover-adjacent actions (add email, disable MFA) push to high end.
