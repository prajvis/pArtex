# Load Balancer Misconfiguration: Cross-User Data Leakage via Missing Session Cookie

**CVE:** N/A  **Severity:** P2 High — PII leak of other users' data

## Overview

Load balancer misconfiguration causes server to return another user's PII (email, user ID, settings) in inline JavaScript when session cookie is absent. Repeated cookieless requests leak different users' data each time → mass enumeration. Data appears in HTML source, invisible in rendered UI — unnoticed by normal users.

Related variant: `whitelistExternalUserEmails` variable exposed on public page reveals users bypassing security controls.

## Indicators of Vulnerability

- App embeds user-specific data (email, user ID, feature flags) in inline `<script>` blocks
- Session/routing cookie controls which backend serves response
- Unauthenticated/cookieless requests receive 200 (not redirect to login)
- Caido passive scan contains email addresses found in response bodies
- Config variables (whitelists, feature flags) exposed in page source to unauthenticated visitors

## Exploitation Methodology

1. Browse app, identify pages embedding user-specific data in JS blocks
2. Note session/routing cookie name
3. Replay request with all cookies removed
4. Inspect response body for different user's data
5. Repeat cookieless request multiple times — each response may expose different user → mass enumeration
6. Check all public pages for config variables in script blocks

## Example Requests and Responses

### Step 1: Identify user data in source

```javascript
// User-specific data in inline script — should not be accessible to others
var userData = {
  email: "user@example.com",
  userId: "12345",
  settings: { ... }
};
```

### Step 2: Replay without session cookie

```http
GET /target-page HTTP/1.1
Host: target.example.com
User-Agent: Mozilla/5.0
# Session/auth cookies intentionally omitted
```

### Step 3: Enumerate users

Repeat cookieless request — each response may contain different user's info.

### Variant: Whitelisted email leakage

```javascript
// On public home page — 17 addresses exposed to any unauthenticated visitor
var whitelistExternalUserEmails = ["user1@company.com", "user2@company.com", ...];
```

## Validation

```bash
# Caido approach:
# 1. Browse authenticated pages → populate HTTP history
# 2. HTTPQL search for email addresses in response bodies
# 3. Verify addresses belong to other accounts (not test account)

# Manual:
# Check passive scan results for emails in HTTP responses
# Test with cookies removed — look for different user data
# Search page source for user-specific data in script blocks
```

Confirm impact: collect 5-10 distinct user records from repeated cookieless requests.

## Key Takeaways

- Leak only visible in HTML source — invisible in rendered page and to affected users
- First-visit users (no session cookie yet) automatically exposed to another user's data on initial load
- Whitelist variant reveals accounts bypassing security controls → targeted follow-on attacks
- Load balancers must not serve session-bound cached responses to unauthenticated requests
- Always inspect response bodies (not rendered UI) for PII and config data
