# Gigya / SAP Customer Data Cloud Registration

Gigya (now SAP Customer Data Cloud) powers identity layer for many enterprise sites (iRobot, various Fortune-500 consumer brands, Salesforce Commerce Cloud tenants). It ships browser SDK (`gigya.*` global) that maintains **internal registration state model** separate from page DOM.

**If you see `accounts.gigya.com`, `cdns.gigya.com`, `gigya.js`, or `apiKey=...` in requests → you are dealing with Gigya. Use JS API below, not DOM fill.**

---

## Why DOM Form Fill Fails on Gigya

`fill` / `fill_form` / `setNativeValue` update DOM only. Gigya submits from its own internal state object — your synthetic DOM values are invisible to it. Submit handler then fires with empty/undefined fields and either:

- Throws silent null-reference error in console, or
- Submits empty payload that server rejects with generic validation error.

Result: ~10 minutes of "why did form do nothing?" debugging.

## Correct Approach: Call JS API in Browser Console

Navigate browser (via the `chrome-devtools` CLI) to any page on target where Gigya SDK is loaded with tenant's correct API key (usually registration page itself, not `accounts.gigya.com`). Then call API via `evaluate_script`.

### Step 1 — `initRegistration`

```javascript
await new Promise(resolve => {
  gigya.accounts.initRegistration({
    callback: r => resolve(r)
  });
});
```

Response contains `regToken` — short-lived token that identifies this registration attempt. **Save it.** Each `register()` call consumes it; reuse returns `400006`.

### Step 2 — `register`

```javascript
await new Promise(resolve => {
  gigya.accounts.register({
    regToken: "<token-from-step-1>",
    email: "<generated-email>",
    password: "<generated-password>",
    profile: {
      firstName: "BugBounty",
      lastName:  "openhunt"
    },
    finalizeRegistration: false,
    callback: r => resolve(r)
  });
});
```

Expected success response: `errorCode: 206006` ("Account Pending Code Verification"). Verification email is dispatched.

If you want to finalize immediately (no email verification gate), pass `finalizeRegistration: true` on **same call** — do not register twice with same regToken.

### Step 3 — Email Verification

User (you) clicks link in verification email:
`https://<target>/accounts/accounts.verifyEmail?ticket=<jwt>&...`

Gigya redirects to `GS/VerifyEmail.aspx?errorCode=206005&regToken=<new-token>&...`.

**206005 is not error — it is happy path.** It means "account pending registration; here is regToken you need to finish." Extract that new `regToken` from redirect URL.

### Step 4 — `finalizeRegistration`

Must run on page with Gigya SDK loaded under **target tenant's API key** (not `accounts.gigya.com`). Navigate back to target site first.

```javascript
await new Promise(resolve => {
  gigya.accounts.finalizeRegistration({
    regToken: "<token-from-step-3>",
    callback: r => resolve(r)
  });
});
```

Success = `errorCode: 0`. Account is now fully registered and logged in.

---

## Error Code Reference

| Code | Name | Meaning | Action |
|------|------|---------|--------|
| `0` | OK | Success | Proceed |
| `206001` | Account Pending Registration | Registration started but never finalized | Login? Extract regToken and call `finalizeRegistration` |
| `206002` | Account Pending Verification | Email sent, user hasn't clicked link | Wait for email, or call `resendVerificationCode` |
| `206005` | Account Pending Registration (verify-email redirect) | Email verified; finish flow | Extract regToken from URL, call `finalizeRegistration` — **happy path** |
| `206006` | Account Pending Code Verification | Email sent immediately after register | Poll mailbox for link |
| `400006` | Invalid parameter | regToken consumed, expired, or corrupted | Call `initRegistration` again for fresh token |
| `400009` | Required parameter missing | Profile/email/password missing | Re-check payload |
| `403043` | Login identifier exists | Email already registered | Pick different `+tag` |

## regToken Lifecycle

- Issued by `initRegistration`.
- **Consumed** by any of: `register`, `finalizeRegistration`, `verifyEmail`.
- Once consumed, any reuse returns `400006`. Call `initRegistration` again for fresh token.
- fresh regToken is also returned via URL after email verification (`GS/VerifyEmail.aspx?regToken=...`) — use that one for `finalizeRegistration`.

## Resending Verification Email

If verification email does not arrive within 60 seconds:

```javascript
// If you still have the original regToken (not yet consumed)
await new Promise(resolve => {
  gigya.accounts.resendVerificationCode({
    regToken: "<token>",
    callback: r => resolve(r)
  });
});
```

If regToken is gone, try logging in with account — Gigya returns `206001` and fresh `regToken` you can pass to `resendVerificationCode`:

```javascript
await new Promise(resolve => {
  gigya.accounts.login({
    loginID: "<email>",
    password: "<password>",
    callback: r => resolve(r)
  });
});
// If r.errorCode === 206001, r.regToken is usable.
```

## Detection Heuristics

You are on Gigya site if any of these are true:

- Requests to `*.gigya.com` / `cdns.gigya.com` / `accounts.<target>.com/accounts.*`
- `window.gigya` is defined in browser console
- Registration page includes `<script src="...gigya.js">`
- Network calls with `?apiKey=<uuid-like>&...` signature
- Email domain `noreply@*.<target>.com` with `(c) 2024 SAP SE` footer

## What NOT to Do

- Do **not** `fill_form` registration fields — Gigya ignores them.
- Do **not** click submit button as replacement for calling `register` — click handler runs but submits empty payload.
- Do **not** reuse regToken after any `register` / `finalizeRegistration` call — always `initRegistration` again.
- Do **not** call `finalizeRegistration` on `accounts.gigya.com` — that page loads SDK with Gigya's own API key, not your tenant's.
