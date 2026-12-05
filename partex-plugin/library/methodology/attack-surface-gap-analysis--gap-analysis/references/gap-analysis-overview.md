# Gap Analysis Overview

## Core Concept

Modern web apps declare API surface in JS bundles — fetch calls, XHR, route defs, GraphQL ops. JS-analysis agent and jxscout extract these. Caido captures actual HTTP traffic through proxy.

**Gap** = endpoints declared in JS with no corresponding Caido traffic. Never exercised because:
- crawler missed UI flow triggering request
- endpoint requires specific user interaction (button click, form submit)
- endpoint behind client-side gating (role check, feature flag)
- endpoint only called in edge cases (error handling, timeout retry)

## Why Gaps Matter

Unhit endpoints are #1 source of undiscovered vulns in mature engagements:

1. **Admin endpoints behind client-side guards**: JS checks `user.role === 'admin'` before rendering admin panel. `/api/admin/users` never called during crawling as regular user. Server may not enforce same check — classic BFLA.
2. **Undocumented internal APIs**: JS bundles reference `/api/internal/debug` or `/api/v1/metrics`. Never appear in Swagger docs or crawl traffic, but exist server-side and may lack auth.
3. **Legacy API versions**: JS references both `/api/v2/users` (current) and `/api/v1/users` (legacy). Only v2 tested. V1 may have weaker controls from before security review.
4. **Hidden parameters**: JS sends `name, email, phone, avatar, birthday, address` to `PUT /api/profile`, but crawler only observed `name, email`. Additional fields are mass assignment candidates.

## Worked Example

### Declared (from JS analysis)
```
POST /api/v1/quiz          → fields: ailment_id, answers[], email
PUT  /api/v1/profile       → fields: name, email, phone, avatar, birthday, address
GET  /api/v1/admin/users   → no fields (GET)
POST /api/v1/admin/users   → fields: username, email, role, permissions
GET  /api/v1/export/csv    → no fields (GET)
POST /api/v1/payment       → fields: amount, currency, card_token
GET  /api/v1/users/{id}    → no fields (GET)
```

### Observed (from Caido)
```
POST /api/v1/quiz
PUT  /api/v1/profile       (only name, email seen in body)
GET  /api/v1/users/123
GET  /api/v1/users/456
```

### Gap (declared - observed)
```
GET  /api/v1/admin/users    → score: 5 (admin) = 5          → DISPATCH
POST /api/v1/admin/users    → score: 5 (admin) + 2 (POST) + 1 (fields) = 8 → DISPATCH
GET  /api/v1/export/csv     → score: 3 (export) = 3         → GAP
POST /api/v1/payment        → score: 4 (payment) + 2 (POST) + 1 (fields) = 7 → DISPATCH
```

### ENRICH (observed with new context)
```
PUT /api/v1/profile → fields [phone, avatar, birthday, address] not seen in Caido
                    → ENRICH: potential mass assignment surface
```

## Path Normalization Rules

1. **Strip query parameters**: `/api/users?page=1&limit=10` → `/api/users`
2. **Collapse numeric segments**: `/api/users/123/posts/456` → `/api/users/{id}/posts/{id}`
3. **Collapse UUID segments**: `/api/users/a1b2c3d4-e5f6-7890-abcd-ef1234567890` → `/api/users/{id}`
4. **Preserve version prefixes**: `/api/v1/users` and `/api/v2/users` are different endpoints
5. **Lowercase**: `/API/Users` → `/api/users`
6. **Strip trailing slashes**: `/api/users/` → `/api/users`
7. **Handle slug-like segments conservatively**: `/api/posts/my-first-post` — keep as-is unless pattern suggests dynamic param

Two paths match if normalized forms are identical. Partial matches (same path, different method) flagged separately as "partially observed."
