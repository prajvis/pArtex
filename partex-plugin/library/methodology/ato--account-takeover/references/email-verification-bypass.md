# Email Verification Bypass

## Overview

Email verification bypass allows registering accounts, confirming email addresses, or taking over existing accounts without genuine ownership of email address. Five main categories: response manipulation (forging success JSON response), magic link TOCTOU (token bound to session not email state), verification code reuse (same token used to trigger and verify delivery), no-verification signup combined with multi-account switching, and cross-context verification trust (verified status in one identity layer trusted globally in another).

## Indicators

- Signup completes without requiring email confirmation
- Email confirmation endpoint returns JSON body with `status` field
- Magic link / password reset links also confirm pending email changes
- Duplicate email registration allowed before verification
- "Switch Accounts" or "Switch Workspace" feature links accounts by email
- Multiple identity layers (per-tenant accounts + centralized identity service)
- GraphQL mutations or REST endpoints for email changes that return success immediately
- Verification code appears in API response that triggers sending

## Variant 1: Response Manipulation Bypass

Server validates token server-side but delegates authorization decision to client-readable JSON field. `"status":"failure"` response replaced w/ forged `"status":"success"` using Caido → app advances registration state + issues session cookie.

**Normal response:**
```json
{"response":{"status":"success","externalID":null,"errors":[]}}
```

**Invalid token response:**
```json
{"response":{"status":"failure","externalID":"xxxx...","errors":[{"code":"1211","message":"User not associated with this external id"}]},"userStatus":null}
```

**Bypass steps:**
1. Navigate to confirmation URL with completely random token.
2. Intercept response in Caido.
3. Replace response body w/ `{"response":{"status":"success","externalID":null,"errors":[]}}`.
4. Forward modified response — application issues session without verifying token.

**Root cause:** No cryptographic binding between server's validation result and subsequent session creation.

**Notes:**
- Error codes (`1210` = invalid token, `1211` = no user associated) reveal validation logic.
- Fragment-based routing (`#/register/confirm/`) means token may be processed client-side before any API call.

---

## Variant 2: Magic Link TOCTOU (Token Bound to Session, Not Email)

Magic link tokens bound to account session rather than re-validated against email address at consumption time. If account email changed between token issuance and token use, server confirms currently pending email rather than email token was issued for.

**Attack chain:**
1. Add `attacker@attacker.example.com` to account as secondary email — don't confirm.
2. Request password reset magic link → sent to `attacker@attacker.example.com`.
3. Before clicking link, change account's pending email to `victim@victim.example.com`.
4. Click magic link in same browser session.
5. Platform authenticates session + confirms currently pending email — `victim@victim.example.com` — without any verification sent to that address.

**Root cause:** TOCTOU — email to confirm is read from current account state at time link is clicked, not state at time link was issued.

---

## Variant 3: Verification Code Reuse (Trigger = Verify Token)

Social sign-up flow prompts for email when OAuth provider supplies none. Endpoint sending verification code also returns code in its response body. Same code accepted by verification endpoint.

**Affected endpoint pattern:**
- `POST /signin/term_accept/one_more` — triggers email send; **returns `code` in response body**
- `GET /signin/term_accept/verify_email?code=XXX` — accepts same `code` w/o verifying email delivery

**Exploitation:**
1. Initiate social provider sign-up using account with no registered email.
2. When prompted, enter victim's email address.
3. Capture API response from trigger endpoint — contains `code=XXX`.
4. Navigate directly to `/signin/term_accept/verify_email?code=XXX`.
5. Platform links attacker's social account to victim's existing account.

---

## Variant 4: No-Verification Signup + Switch Accounts

App allows registration with any email + immediately grants dashboard access without confirmation. "Switch Accounts" feature lists all teams/workspaces associated with registered email, regardless of who originally created them.

**Step 1: Register with victim's email:**
```http
POST /register HTTP/1.1
Host: target.example.com
Content-Type: application/x-www-form-urlencoded

name=Attacker&team=AttackerTeam&email=victim@company.com&password=attacker123
```
Response: `302 → /dashboard` (no verification required)

**Step 2:** Navigate to Switch Accounts — all teams/workspaces for `victim@company.com` are listed.

**Step 3:** Click on victim's team/workspace → full access.

**Indicators:**
- No email verification during signup
- Duplicate email registration accepted
- "Switch Accounts" / "Switch Workspace" / multi-team feature
- No notification to existing account owner when duplicate signup occurs

---

## Variant 5: Cross-Context Verification Trust (Multi-Layer Identity)

Platform w/ multiple identity layers (per-store accounts + centralized identity service) — email verification status from one context incorrectly trusted in another. Combined w/ API endpoint changing email without sending confirmation → pre-verify email in low-privilege context, swap email to victim's address, create centralized identity skipping all verification.

**Attack chain:**

**Step 1: Mark attacker email as verified** — use legitimate feature (e.g., creating development store via partner dashboard) to flag attacker's email as "verified."

**Step 2: Swap email to victim's address via unverified endpoint:**
```
POST /graphql-proxy/admin

{
  "operationName": "StaffMemberUpdate",
  "variables": {
    "id": "gid://platform/StaffMember/<ATTACKER_STAFF_ID>",
    "input": {
      "email": "victim@example.com"
    }
  },
  "query": "mutation StaffMemberUpdate($id: ID!, $input: StaffMemberInput!) {
    staffMemberUpdate(id: $id, input: $input) {
      staffMember { email }
    }
  }"
}
```
No confirmation email is sent.

**Step 3:** Initiate centralized identity creation — system detects email "already verified" (from Step 1) + skips confirmation entirely.

**Step 4:** Set password on new centralized identity linked to victim's email.

**Key indicators to test:**
- GraphQL mutations or REST endpoints for profile updates returning success w/o confirmation
- No notification sent to old or new email after email change
- No re-authentication required before email change
- Activation links in developer/partner portals marking emails as verified
- Shared verification status across different app contexts

---

## Variant 6: Security Bot Auto-Click — Corporate Identity Verification Without Owner Action

Enterprise email security gateways (Proofpoint, Mimecast, Symantec, Microsoft Defender for Office 365 Safe Links) automatically fetch and open every link in incoming emails for threat scanning. If app triggers email verification on bare HTTP GET, security bot verifies email address without any action from real owner.

**Attack chain:**
1. Register account w/ attacker's own email.
2. Change account email to corporate address at target organization known to use aggressive link-scanning bots.
3. Verification email sent to corporate address.
4. Organization's scanning bot fetches verification URL.
5. Platform marks corporate email as verified — no real owner action required.

**Detection indicators:**
- Verification event follows email delivery within seconds
- Non-human User-Agent or known scanning IP range in verification request
- No corresponding login session from new email's domain after verification

**Remediation:**
- Require secondary confirmation step after page load (CSRF token via POST) rather than verifying on bare GET
- Gate verification on rendered page click, not URL fetch

---

## Validation

For each variant, confirm impact by:
1. Attempting to log in using attacker-controlled credentials.
2. Accessing account data, settings, or linked workspaces to demonstrate control.
3. Confirming victim received no notification at any point.

---

## Key Takeaways

- Email verification must be re-checked at point of use, not only at point of issue.
- Verification codes must never appear in API responses — only in email.
- Verification status must be scoped to context where it was granted; cross-context trust is design flaw.
- Signup flows skipping email confirmation must never allow access to existing accounts associated w/ that email.
- When "Switch Accounts" or workspace-linking feature exists, test what happens when duplicate email is registered w/o verification.
- Always evaluate multi-layer identity systems for context-crossing verification trust.
