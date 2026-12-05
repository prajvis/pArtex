# SCIM Provisioning Abuse for Silent Email Change Account Takeover

## Overview

SCIM platform validates `username` against org domain but not `email` → org admin silently changes any user's email to attacker-controlled value via SCIM sync — no notification sent. Combined with password reset → full ATO.

---

## Indicators of Vulnerability

- Platform supports SCIM provisioning through IdP
- Platform validates `username` against org's verified domain but not `email` field
- No notification sent to user when email changed via SCIM
- Default/predictable accounts in every org (demo, support, generic role accounts)
- Password resets after SCIM-initiated email change deliver link to new (attacker-controlled) email

---

## Technique

### Prerequisites

1. Attacker has org admin access with SCIM provisioning enabled
2. Org has verified domain on target platform
3. SSO/SCIM integration configured through IdP

### Attack Chain

1. In IdP, create user with attacker-controlled email matching verified domain (`attacker@verified.com`)
2. Import existing org users into IdP via SCIM
3. Assign target victim account to attacker-controlled IdP user
4. Edit assignment: keep `username` as victim's original (passes domain validation), change `email` to `attacker@verified.com`
5. Save — SCIM sync pushes change silently, no notification to victim
6. Trigger password reset for new attacker-controlled email → reset link to attacker
7. Complete reset → log in as victim

### Example SCIM Payload (Okta sync)

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "userName": "victim.username@verified.com",
  "emails": [
    {
      "value": "attacker@verified.com",
      "primary": true
    }
  ],
  "active": true
}
```

Platform accepts `userName` (passes domain validation) but doesn't validate `emails[].value` against verified domain.

---

## Testing Guidance

- Check whether `email` in SCIM user updates is validated against org's verified domain
- Compare what platform validates: `username`, `email`, or both against verified domain
- Test whether SCIM email changes trigger notifications to previous email
- Test whether password resets following SCIM-initiated email change notify original email
- Enumerate default/demo/predictable accounts in every org as high-value targets

---

## Attack Surface Checklist

- [ ] SCIM provisioning enabled and connected to IdP
- [ ] Org has verified domain on target platform
- [ ] `email` field in SCIM user objects not validated against verified domain
- [ ] No notification sent to users when email changed via SCIM
- [ ] Default/predictable user accounts exist in org
- [ ] Password reset flow delivers to whatever email is currently on file

---

## Key Takeaways

- SCIM provisioning endpoints must apply same field-level validation as direct API updates — all identity fields (username, email, aliases) validated against verified domain.
- Silent email changes via SCIM leave no notification trail — discovered only when legitimate user loses access.
- Org-level admin access should not grant reassigning another user's login email to unverified address.
- Platforms federating identity management to third-party IdPs must audit what IdP can change and enforce constraints server-side, independent of IdP-level controls.
