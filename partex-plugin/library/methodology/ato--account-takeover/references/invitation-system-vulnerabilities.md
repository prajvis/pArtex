# Invitation System Vulnerabilities

## Overview

Invite lifecycle attack surface: token generation, delivery, acceptance, post-acceptance state. Root causes: tokens leaked in API responses, acceptance not binding token to invited email, no expiry/single-use, lifecycle not tied to inviter's access.

## Indicators

- Multi-tenant/multi-user SaaS with admin-driven invite flow
- Invite acceptance endpoints accepting user-supplied email/identity params
- Invitation URLs with tokens in query string (Referer-leakable)
- HTTP (non-HTTPS) invitation links
- Invite creation responses including token in JSON body
- Acceptance endpoints named `activate-user`, `reset-password`, etc.

---

## Variant 1: Token Leakage in API Response Body

```
1. Log in as admin, navigate to invite functionality
2. Enter target email, click Invite
3. Intercept response in Caido (right-click → Do Intercept → Response to this request)
4. In response body, locate invitation token (`token`, `invite_token`, `code`, UUID fields)
5. Construct acceptance URL: https://target.example.com/invite/accept?token=<LEAKED_TOKEN>
6. Open in browser. Enter attacker-controlled email. Complete verification.
```

**Checklist:**
- [ ] Intercept responses to all invite/share/collaborate flows
- [ ] Look for tokens, UUIDs, codes in response body or `Set-Cookie` headers
- [ ] Test whether invite acceptance validates email matches original recipient
- [ ] Test whether token is single-use

---

## Variant 2: Token-Email Binding Failure

Acceptance endpoint accepts email as POST param, doesn't validate it matches invited email.

```
POST /activate-invited-user
email=invited@attacker.com&password=newpassword&token=INVITE-TOKEN-HERE

# Change email to victim:
POST /activate-invited-user
email=owner@victim.example.com&password=attackerchosen&token=INVITE-TOKEN-HERE
```

---

## Variant 3: Seven Token Hijacking Attack Vectors

### 3.1 HTTP Token Interception
```
http://target.example.com/team/org/?invite_token=67fbhv7595bchfbf
```

### 3.2 Token Leakage via Referer Header
Token in URL leaks via `Referer` when victim clicks outbound link on acceptance page.

### 3.3 Token Not Bound to Email
```http
GET /team/org/?invite_token=67fbhv7595bchfbf
Cookie: session=attacker_session
```

### 3.4 Organization Substitution (IDOR)
```http
GET /team/targetorg/?invite_token=67fbhv7595bchfbf
```

### 3.5 Token Algorithm Prediction
Request multiple invitations, decode from base64/hex, look for patterns (timestamps, sequential IDs). Check JS source for client-side token generation.

### 3.6 Cross-Account Token Acceptance
```http
POST /api/invitations/accept
Cookie: session=victim_session
Content-Type: application/json

{"token": "67fbhv7595bchfbf"}
```

### 3.7 Role Escalation via Invitation
```http
POST /api/invitations/accept
Content-Type: application/json

{"token": "67fbhv7595bchfbf", "role": "admin"}
```

### Full Testing Checklist

- [ ] Invitation URL uses HTTP vs HTTPS
- [ ] Token present in URL (Referer-leakable)
- [ ] Token works with different authenticated user's session
- [ ] Token works with different organization name
- [ ] Token is guessable/predictable (sequential, timestamp, UUID v1)
- [ ] Token mentioned in JS source with encode/decode logic
- [ ] Token grants privilege escalation (member → admin)
- [ ] Token has no expiry
- [ ] Token is single-use (test re-use)
- [ ] Email param user-controlled at acceptance and not validated against token

---

## Variant 4: Invitation Persistence After Inviter Removal

- Pending invites remain valid after inviter removed
- Accepted members retain privileges after inviter removed
- Test cascading revocation: if A invites admin B and B invites C, does removing A affect B and C?

| Signal | Meaning |
|--------|---------|
| Pending invites remain valid after inviter removal | No invitation lifecycle management |
| Accepted members retain privileges | No cascading access revocation |
| No audit trail linking invitations to inviters | Difficult to identify privilege propagation |

---

## Variant 5: Email Change Without Password Re-auth (UI vs API Inconsistency)

Profile UI requires current password before email change, but admin panel API accepts email updates without re-auth.

```
POST /admin/agency-user.php HTTP/1.1
Host: target.example.com
Content-Type: application/x-www-form-urlencoded

submit=1&login=admin&token=<csrf_token>&userid=1&email_address=attacker@example.com&agencyid=1
```

Chain: change victim admin's email → password reset → reset link to attacker email → full admin access.

---

## Validation

1. **Token leakage:** Token appears in invite creation API response.
2. **Email binding:** Different email alongside token accepted (200 vs 400/403).
3. **Session binding:** Accepting invite with different session works.
4. **Persistence:** After removing inviter, pending invites still listed/accepted.
5. **UI vs API:** Remove `current_password` param → email change succeeds.

---

## Key Takeaways

- Invitation tokens generated server-side, delivered exclusively via email — never in API responses.
- Acceptance endpoints must validate submitting user's email matches invite recipient; tokens bound to identity.
- Invitation lifecycle must be coupled to inviting user's access status.
- All email-change operations must enforce same re-auth requirement server-side regardless of endpoint.
- Seven token attack vectors (HTTP interception, Referer leakage, reuse, predictable generation, org substitution, cross-account replay, role escalation) tested systematically.
