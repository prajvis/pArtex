# Advanced Response Tampering Techniques

## Overview

Beyond basic boolean flipping and role manipulation, advanced response tampering targets pagination limits, error responses, client-side validation, WebSocket messages, redirect chains, and debug interfaces. Key principle: any data server sends that influences client behavior is a tampering target.

## Pagination Limit Manipulation

### Response-Side Tampering

```json
// Original response
{"data": [...10 items...], "pagination": {"page": 1, "pageSize": 10, "total": 5000}}

// Tampered response — increase pageSize to see if client requests more
{"data": [...10 items...], "pagination": {"page": 1, "pageSize": 10000, "total": 5000}}
```

### Request-Side Tampering

More effective — change request parameter directly:

```bash
# Original request
GET /api/users?page=1&pageSize=10

# Tampered request — test server-side limit enforcement
GET /api/users?page=1&pageSize=10000
GET /api/users?page=1&limit=-1
GET /api/users?page=1&pageSize=999999
```

If server returns more data than UI intended: data exposure issue (server trusts client-specified pagination).

## Error-to-Success Conversion

Changing error responses to success reveals what happens when client believes operation succeeded:

| Match | Replace | Discovery |
|-------|---------|-----------|
| `"error":true` | `"error":false` | Client may proceed to next step, revealing follow-up API calls |
| `"status":"failed"` | `"status":"success"` | Client may display result data included alongside error |
| `HTTP/1.1 422` | `HTTP/1.1 200` | Validation error hidden — client submits to next endpoint |
| `HTTP/1.1 429` | `HTTP/1.1 200` | Rate limit hidden — reveals what response would contain |

### Hidden Validation Flow

Some APIs return errors with partial data:

```json
{
  "error": true,
  "message": "Payment required",
  "data": {
    "reportUrl": "/api/reports/12345/download",
    "previewData": [...partial sensitive data...]
  }
}
```

Changing `"error": true` to `"error": false` causes client to process `data` field, revealing URLs and data sent but hidden by error state.

## Client-Side Validation Removal

### JavaScript Removal via Response Tampering

```html
<!-- Original -->
<script src="/js/validation.js"></script>
<form onsubmit="return validateForm()">

<!-- Tampered — remove validation script reference -->
<form>
```

Match & replace: `<script src="/js/validation.js"></script>` → (empty string)

Allows submitting forms with arbitrary data, bypassing client-side length limits, format checks, character restrictions.

### API Response Validation Rules

Some APIs return validation rules that client enforces:

```json
{
  "fields": {
    "amount": {"max": 1000, "min": 1},
    "description": {"maxLength": 100},
    "recipients": {"max": 5}
  }
}
```

Tamper to remove restrictions:

```json
{
  "fields": {
    "amount": {"max": 999999999, "min": -999999999},
    "description": {"maxLength": 999999},
    "recipients": {"max": 999999}
  }
}
```

Then test if server enforces limits independently.

## WebSocket Message Tampering

### Permission Escalation in Real-Time Apps

```json
// Incoming WebSocket message defining user permissions
{"type": "permissions", "data": {"canModerate": false, "canBan": false}}

// Tampered
{"type": "permissions", "data": {"canModerate": true, "canBan": true}}
```

Client may enable moderation UI. Test if server validates permissions when moderation actions submitted.

### Message Type Manipulation

```json
// Change message type to see how client handles unexpected types
{"type": "notification", "data": {"message": "Hello"}}
// Change to:
{"type": "admin_broadcast", "data": {"message": "Hello"}}
```

## Redirect Chain Analysis

1. Enable `302 → 200` rule
2. Follow login/logout/OAuth flow
3. At each redirect step, inspect response body and headers
4. Look for tokens, session IDs, state parameters in redirect URLs and response bodies
5. Disable rule and replay flow to understand complete chain

### OAuth Token in Redirect

```http
HTTP/1.1 302 Found
Location: https://app.example.com/callback?code=AUTH_CODE&state=STATE_VALUE

<!-- Response body (normally never seen by the user): -->
<html><body>Redirecting... Token: eyJhbGci...</body></html>
```

## Debug Header Injection

| Header | Value | Purpose |
|--------|-------|---------|
| `X-Debug` | `true` | Verbose error responses |
| `X-Debug-Token` | `debug` | Framework debug toolbar |
| `X-Request-Id` | `trace-me` | Request tracing |
| `X-Forwarded-For` | `127.0.0.1` | Internal network simulation |
| `X-Real-IP` | `127.0.0.1` | IP-based access control bypass |
| `X-Original-URL` | `/admin` | URL rewriting in reverse proxies |

## Decision Tree by Application Type

| Application Type | Primary Technique | Reason |
|-----------------|-------------------|--------|
| React/Angular/Vue SPA | Boolean/role flipping | UI rendering based on API data |
| Server-rendered (Rails, Django) | Status code tampering | Server controls rendering; status codes gate pages |
| Mobile API backend | Pagination manipulation | Mobile apps use smaller page sizes |
| Real-time app (chat, collab) | WebSocket tampering | Permissions sent via WebSocket |
| OAuth/SSO application | Redirect interception | Tokens and codes in redirect params |
| API-first application | Error-to-success conversion | Hidden data in error responses |

## Integration with Browser DevTools

Caido handles transport-level tampering. For DOM-level manipulation:

1. **Caido:** Tamper API responses before browser receives them
2. **DevTools Console:** Modify in-memory JavaScript state after page loads
3. **DevTools Network:** Modify and replay individual requests
4. **DevTools Application:** Modify localStorage, sessionStorage, cookies directly

**Combined workflow:** Caido flips feature flag in API response → DevTools inspects newly rendered component's event handlers and identifies API calls it makes.

## Key Takeaways

- Every field in API response influencing client behavior is tampering target — not just booleans and roles
- Error responses often contain partial data client normally hides — converting errors to success reveals it
- Client-specified pagination limits are common server-side enforcement gap
- WebSocket messages carrying permission data enable real-time UI manipulation
- Redirect interception essential for OAuth/SSO testing — tokens visible in intermediate responses
- Caido (transport-level) + DevTools (DOM-level) provides full tampering surface coverage
