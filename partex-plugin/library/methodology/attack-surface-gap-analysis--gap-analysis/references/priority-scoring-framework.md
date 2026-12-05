# Priority Scoring Framework

## Scoring Rubric

Each unhit endpoint scores cumulatively. Higher score = higher-value untested attack surface.

### Indicator Scores

| Indicator | Score | Pattern Match | Rationale |
|-----------|-------|--------------|-----------|
| **Admin/management path** | +5 | `/admin`, `/manage`, `/internal`, `/dashboard/admin`, `/backoffice`, `/ops`, `/staff`, `/moderator`, `/superuser` | Admin endpoints with missing BFLA are consistently P1-P2 |
| **Auth-related path** | +4 | `/auth`, `/login`, `/oauth`, `/token`, `/password`, `/mfa`, `/session`, `/verify`, `/register`, `/reset`, `/confirm` | Auth flaws enable ATO — high bounty value |
| **Payment/financial path** | +4 | `/payment`, `/billing`, `/charge`, `/refund`, `/subscription`, `/invoice`, `/balance`, `/wallet`, `/transfer`, `/checkout` | Payment logic flaws have direct financial impact |
| **File handling path** | +3 | `/upload`, `/export`, `/download`, `/import`, `/file`, `/attachment`, `/media`, `/document`, `/asset` | File uploads enable RCE; exports may leak data |
| **Data export/bulk path** | +3 | `/export`, `/dump`, `/backup`, `/csv`, `/report`, `/bulk`, `/batch`, `/archive` | Bulk ops may bypass per-record authz |
| **User data path** | +2 | `/users`, `/profile`, `/account`, `/settings`, `/preferences`, `/me`, `/member` | IDOR candidates |
| **State-changing method** | +2 | POST, PUT, DELETE, PATCH | Write ops have higher impact |
| **GraphQL endpoint** | +2 | Any `graphql` match kind | GraphQL often lacks per-field authz |
| **Has field inventory** | +1 | Fields known from JS analysis | Known fields enable targeted param testing |
| **Client-side gated** | +1 | JS route guard checks role/permission | Client gating without server enforcement = BFLA |

### Score Thresholds

| Score | Classification | Action |
|-------|---------------|--------|
| >= 6 | Critical gap | DISPATCH immediately with P2 priority |
| 4-5 | High gap | DISPATCH with P3 priority |
| 2-3 | Medium gap | Log as GAP for future sessions |
| 0-1 | Low gap | Log as GAP, low priority |

### Worked Scoring Examples

**Example 1: POST /api/admin/users (fields: username, email, role)**
- Admin path: +5
- State-changing method (POST): +2
- Has field inventory: +1
- **Total: 8** → DISPATCH (P2)

**Example 2: GET /api/v1/export/csv**
- Data export path: +3
- **Total: 3** → GAP (logged)

**Example 3: DELETE /api/v1/users/{id}**
- User data path: +2
- State-changing method (DELETE): +2
- **Total: 4** → DISPATCH (P3)

**Example 4: POST /api/v1/payment/charge (fields: amount, currency, token)**
- Payment path: +4
- State-changing method (POST): +2
- Has field inventory: +1
- **Total: 7** → DISPATCH (P2)

**Example 5: GET /api/v1/health**
- No indicators match
- **Total: 0** → GAP (low priority)
