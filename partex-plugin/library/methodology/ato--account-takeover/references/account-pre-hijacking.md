# Account Pre-Hijacking

## Overview

Attacker acts before victim creates account, gains access after victim signs up. Requires only victim's email or username.

Nine variants: merge attack, unexpired session, trojan identifier, unexpired email-change token, non-verifying IdP, session persistence after deletion + username reuse, SSO bound to mutable username, provisioning endpoint substitution, missing duplicate email validation.

---

## Indicators of Vulnerability

- Service supports classic (password) + federated (SSO/OAuth) login, merges accounts on same email without re-verification
- Sessions for deleted, unverified, or pre-claimed accounts never invalidated
- Secondary identifiers (phone, recovery email) addable before email verification completes
- Pending email-change tokens remain valid after account with target address independently created
- SSO sessions bound to mutable username not immutable user ID
- Deleted usernames reclaimable directly or via indirect paths (e.g., org-to-personal conversion)

---

## Variant 1: Classic-Federated Merge Attack

1. Attacker registers classic account using victim's email with attacker-chosen password
2. Victim later signs up via SSO — service detects matching email and merges both login methods
3. Attacker logs in using classic password

```
Step 1: Create classic account with victim@example.com + attacker-controlled password
Step 2: Leave email verification incomplete
Step 3: In separate browser, sign in via OAuth/SSO with victim@example.com credentials
Step 4: Check if SSO flow merges into existing classic account
Step 5: Return to original session / log in with classic password
Step 6: Confirm account access — if succeeds, pre-hijacking via merge confirmed
```

---

## Variant 2: Unexpired Session After Account Claim

```
Step 1: Register attacker@example.com — note session cookie
Step 2: Keep session alive in Browser A
Step 3: In Browser B, complete email verification as victim
Step 4: Return to Browser A and refresh — check if session still provides access
Step 5: If persists without re-auth → unexpired session pre-hijacking confirmed
```

---

## Variant 3: Trojan Identifier (Secondary Recovery Method)

```
Step 1: Register with victim's email
Step 2: Before victim verifies, add attacker-controlled phone/recovery email
Step 3: Trigger account verification as victim (from another browser)
Step 4: Initiate password reset via attacker-controlled recovery identifier
Step 5: Confirm reset succeeds → trojan identifier viable
```

---

## Variant 4: Unexpired Email Change Token

```
Step 1: Create account with attacker@example.com
Step 2: Request email change to victim@example.com — record change token from confirmation email
Step 3: In second browser, sign up as victim@example.com via SSO
Step 4: Apply email-change token after victim's account exists
Step 5: Check whether token accepted and account state affected
```

---

## Variant 5: Non-Verifying Identity Provider

```
Step 1: Identify IdPs accepted by target that allow unverified email claims
Step 2: Register at IdP with victim@example.com (no verification required)
Step 3: Use IdP SSO to create account at target
Step 4: In second browser, have victim sign up classically
Step 5: Test whether IdP-linked and classic accounts merge
Step 6: Test whether attacker's IdP credentials grant access to victim's account
```

---

## Variant 6: Session Persistence After Account Deletion + Username Reuse

1. Attacker creates account with chosen username
2. Requests deletion — session cookies remain in browser, never invalidated server-side
3. All pages return 404 but session token technically valid
4. Victim creates new account, converts to org → frees old personal username slot
5. Victim/any user claims deleted username as new personal username
6. Attacker refreshes stale session → "reactivated" → access to new account holder's data

```
Step 1: Register with chosen username in Browser A — preserve cookies
Step 2: Request account deletion
Step 3: Verify Browser A shows 404 — confirm cookie still present
Step 4: In Browser B, create new account, convert it to org
        (org conversion often prompts for new personal username, bypassing cooldown)
Step 5: Choose deleted username as new personal username
Step 6: Refresh Browser A — check if stale session resolves account data
```

---

## Variant 7: SSO Session Bound to Mutable Username

```
Step 1: Authenticate to downstream SSO service as User A — preserve session token
Step 2: Change username on IdP
Step 3: Confirm downstream service session still works (not invalidated)
Step 4: Have User B claim old username (directly or via conversion/cooldown bypass)
Step 5: Check if User A's stale downstream session now reflects/overlaps User B's context
Step 6: Attempt actions in stale session, compare data with User B's account
```

---

## Reconnaissance

```bash
# General pre-hijacking recon:
# - Map all login methods (classic + which SSO providers)
# - Check account merge: does SSO login with existing email merge or create new?
# - Test session invalidation: does verifying/claiming kill prior sessions?
# - Can phone/recovery email be added pre-verification?

# Username reuse recon:
# - Check if deleted usernames immediately reclaimable or have cooldowns
# - Look for indirect reclaim paths: org conversion, namespace changes, admin actions
# - Test if session cookies for deleted accounts expire server-side

# SSO session binding recon:
# - After changing username on IdP, test if downstream sessions still resolve
# - Inspect session tokens: encode username (mutable) or user ID (immutable)?
# - Check all downstream integrations/subdomains accepting IdP SSO

# Systems using usernames as session keys inherently more susceptible than UUID-based
# Org-to-personal conversion flows often bypass username cooldown restrictions
```

---

## Validation

1. Pre-hijacking via merge: log in with attacker credentials after victim SSO signup → access to victim data
2. Session persistence: preserved pre-deletion session cookie resolves data after new user claims username
3. Trojan identifier: password reset completes via attacker-controlled recovery contact on claimed account
4. Document attack steps, show access to victim-owned data, confirm victim unaware

---

## Key Takeaways

- Pre-hijacking is silent — victim experiences normal signup with no indication of compromise
- Sessions must be invalidated at account claim/verification time — not on logout
- SSO session tokens should bind to immutable user IDs, never mutable usernames
- Username reassignment (including via indirect conversion) should trigger full session invalidation across all downstream services
- Pending state (unverified accounts, pending email changes, unverified secondary identifiers) should expire aggressively
- Org conversion flows are common bypass for username cooldown restrictions — deserve independent security review
- Signup flows using separate provisioning endpoints must re-validate email ownership at provisioning step

---

## Variant 8: Provisioning Endpoint Email Substitution

1. Begin normal signup with any email
2. Intercept final provisioning request
3. Change `EmailAddress` param to victim's email
4. Server provisions account with substituted email — no verification required

```
Step 1: Begin signup with attacker-controlled email
Step 2: Intercept final provisioning request (distinct endpoint from form page)
Step 3: Replace EmailAddress with victim@example.com
Step 4: Forward — check if account created/accessed under victim's email
Step 5: Try with existing account's email to confirm ATO
```

---

## Variant 9: Missing Duplicate Email Validation

1. Attacker learns victim's email
2. Registers new account with victim's email — server accepts with no uniqueness check
3. Attacker's chosen password stored for that email
4. Attacker logs in with victim's email + attacker's password → full ATO

No email verification = completely silent — legitimate owner never notified or asked to confirm ownership.
