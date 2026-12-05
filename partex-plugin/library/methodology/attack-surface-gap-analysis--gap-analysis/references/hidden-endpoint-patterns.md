# Hidden Endpoint Exploitation Patterns

## Pattern 1: Admin Routes Behind Client-Side Gating

**Signal:** JS routing shows admin paths with client-side role guards but endpoint never hit in Caido.

**Example:**
```javascript
// From JS analysis:
// Route guard: if (user.role !== 'admin') redirect('/dashboard')
// Endpoint: GET /api/admin/users, POST /api/admin/users
```

**Why valuable:** Client-side role checks are cosmetic. Server may not enforce same check. Most common BFLA pattern — developer assumed UI would prevent non-admin access.

**Test approach:**
1. Authenticate as low-privilege user
2. Send GET/POST to admin endpoint directly via Caido proxy
3. If server returns 200 with data → BFLA confirmed
4. If 403 → check if response body leaks data

**Recommended specialist:** `broken-access-control`

---

## Pattern 2: Legacy API Versions

**Signal:** JS references both `/api/v2/users` (observed in Caido) and `/api/v1/users` (not observed).

**Why valuable:** Legacy API versions often:
- Missing security controls added in later versions
- Missing rate limiting
- Using weaker auth (API key vs OAuth)
- Returning more data (over-fetching before response trimmed)

**Test approach:**
1. Replace `/v2/` with `/v1/` in known-working requests
2. Compare response schemas — does v1 return more fields?
3. Test authz — does v1 enforce same access controls?
4. Test rate limiting — does v1 have same limits?

**Recommended specialist:** `broken-access-control` or `api-recon`

---

## Pattern 3: Internal/Debug Endpoints

**Signal:** JS bundles reference `/api/internal/`, `/api/debug/`, `/_debug/`, `/api/metrics`, `/api/health/detailed`.

**Why valuable:** Debug endpoints often:
- Excluded from auth middleware
- Return verbose error info (stack traces, config)
- Provide direct DB access or admin functions
- Left enabled accidentally in prod

**Test approach:**
1. Send unauthenticated GET to each internal endpoint
2. If 200 → immediate info disclosure finding
3. Check response for: config values, env vars, DB connection strings, internal IPs
4. If 401/403 → try common debug tokens (`?debug=true`, `X-Debug: 1`)

**Recommended specialist:** `information-disclosure` or `broken-access-control`

---

## Pattern 4: Undocumented GraphQL Operations

**Signal:** Jxscout `graphql` match kind finds mutation/query strings not seen in Caido traffic.

**Why valuable:** GraphQL ops declared in JS but not exercised may include:
- Admin mutations (deleteUser, updateRole, resetPassword)
- Bulk queries (exportAllUsers, listAllOrganizations)
- Debug queries (introspectionQuery, __schema)

**Test approach:**
1. Send exact GraphQL operation from JS to GraphQL endpoint
2. Test with low-privilege auth — does server authorize per-operation?
3. Check for introspection if not already tested
4. Test mutation with minimal required fields

**Recommended specialist:** `graphql-injection` or `broken-access-control`

---

## Pattern 5: File Upload/Export Without Observed Traffic

**Signal:** JS declares `/api/upload`, `/api/export/pdf`, `/api/import/csv` but no file ops in Caido.

**Why valuable:** File handling endpoints are high-risk:
- Upload: unrestricted file types → RCE
- Export: may include data from other users → IDOR
- Import: CSV/XML injection, SSRF via import URL

**Test approach:**
1. For upload: test file type restrictions, filename injection, path traversal
2. For export: test with different user IDs, check if export includes cross-tenant data
3. For import: test with malicious CSV/XML payloads

**Recommended specialist:** `upload-insecure-files` (upload), `broken-access-control` (export), `ssrf` (import with URL)

---

## Pattern 6: Payment/Financial Endpoints Not Exercised

**Signal:** JS declares payment flow endpoints (charge, refund, subscription) but tester hasn't gone through checkout.

**Why valuable:** Payment logic is highest-value business logic bugs:
- Negative amount manipulation
- Currency confusion
- Discount code reuse
- Race conditions on balance operations

**Test approach:**
1. Send payment requests with manipulated amounts (0, -1, 0.001)
2. Test discount/coupon code reuse
3. Test for IDOR on payment confirmations
4. Test step-skipping in multi-step checkout

**Recommended specialist:** `business-logic-errors`
