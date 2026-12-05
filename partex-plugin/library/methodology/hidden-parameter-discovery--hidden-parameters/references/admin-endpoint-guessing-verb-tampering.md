# Admin Endpoint Discovery via HTTP Verb Tampering and Response Fingerprinting

**Source:** medium.com/@tarekmohamed_20773 (2019-09-04)
**Impact:** Admin takeover — create new admin users, access all member data, take over organization

## Discovery: Response Code Fingerprinting

Different status codes fingerprint endpoint existence:
- **404:** Endpoint doesn't exist
- **405 Method Not Allowed:** Endpoint exists, wrong HTTP method

```
GET /api/v2/members/  → 404
GET /api/v2/users/    → 404
GET /api/v2/user/     → 405  (EXISTS)
```

## Exploit Chain

1. Identify API prefix from existing authenticated requests (e.g., `/api/v2/search/suggestion/counterparty/`)
2. Fuzz common admin endpoints:
   ```
   /api/v2/member/  /api/v2/members/  /api/v2/users/
   /api/v2/user/    /api/v2/admin/    /api/v2/roles/
   ```
3. 405 responses → endpoint exists → switch to POST/PUT
4. Read error messages for missing parameters (API returned: "missing required parameters in body")
5. Infer param names from existing API requests, error messages, or JS source
6. Submit crafted POST w/ admin-role params → create new admin user

## Common Admin Endpoint Patterns

```
/api/v{1,2,3}/user/           /api/v{1,2,3}/users/
/api/v{1,2,3}/admin/          /api/v{1,2,3}/member/
/api/v{1,2,3}/members/        /api/v{1,2,3}/roles/
/api/v{1,2,3}/permissions/    /api/v{1,2,3}/organizations/
/api/v{1,2,3}/accounts/       /api/v{1,2,3}/staff/
/api/v{1,2,3}/superuser/
```

## HTTP Verb Tampering

After 405 on GET, try: `POST`, `PUT`, `PATCH`, `DELETE`. Verbose 400/422 errors often reveal required param names.

## Testing Checklist

- [ ] Extract API base path from authenticated requests in Caido
- [ ] Fuzz `/api/v{N}/{common_admin_paths}` w/ GET
- [ ] Identify 405 responses
- [ ] Retry w/ POST/PUT on 405 endpoints
- [ ] Read 400/422 error messages for param hints
- [ ] Test w/ low-privileged user token — if admin endpoint accessible, missing auth check
- [ ] Look for `role`, `admin`, `is_admin`, `permissions` params in body
