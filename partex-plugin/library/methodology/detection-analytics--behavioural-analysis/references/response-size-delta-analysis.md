# Response Size Delta Analysis

## Detection Methodology

### Building Size Profiles

For each path group, collect response sizes:

```
Path: GET /api/v1/users/{id}
  Request 50: 200, 0.8KB
  Request 51: 200, 3.2KB
  Request 52: 200, 0.8KB
  Request 53: 200, 3.1KB
```

### Anomaly Thresholds

| Size Ratio (max/min) | Classification |
|----------------------|----------------|
| > 2.0x | Strong anomaly — different response structures |
| 1.2x - 2.0x | Moderate — conditional field inclusion |
| < 1.2x | Normal variance |

### Filtering Out Expected Variance

**Ignore:**
- Different IDs returning different data (user with 10 posts vs 0 posts) — expected
- Paginated responses with different page sizes
- Responses including timestamps or nonces
- HTML responses with dynamic content

**Focus on:**
- Same endpoint, same auth level, unexpectedly different sizes
- Same endpoint, different auth levels, lower auth gets more data than expected
- Error responses with different sizes for similar invalid inputs

### Common Size Delta Patterns

#### 1. Conditional Field Inclusion (IDOR/AuthZ)
```
GET /api/users/123 (regular user viewing self)     → 0.8KB: {name, email, avatar}
GET /api/users/456 (regular user viewing admin)     → 3.2KB: {name, email, avatar, internal_notes, permissions, balance}
```

#### 2. Error Message Enumeration
```
POST /api/auth/login (valid user, wrong pass)    → 0.3KB: {"error": "Invalid password"}
POST /api/auth/login (invalid user)              → 0.2KB: {"error": "Authentication failed"}
```

#### 3. Verbose Error Disclosure
```
GET /api/data/valid-id      → 1.2KB: {data object}
GET /api/data/invalid-id    → 3.5KB: {error, stack_trace, query, file_path}
```

#### 4. Auth-Dependent Response
```
GET /api/profile (with admin cookie)     → 2.1KB: {full profile + admin fields}
GET /api/profile (with user cookie)      → 0.9KB: {basic profile only}
GET /api/profile (no auth)               → 0.5KB: {public profile only}
```
Expected, but check if no-auth response still contains sensitive data.

### Verification via Body Comparison

```bash
npx -y tsx ${CLAUDE_PLUGIN_ROOT}/skills/caido-mode/caido-client.ts get REQUEST_50 --max-body-chars 3000
npx -y tsx ${CLAUDE_PLUGIN_ROOT}/skills/caido-mode/caido-client.ts get REQUEST_51 --max-body-chars 3000
```

Diff JSON structures: identify fields present in larger response absent in smaller. Assess sensitivity:
- Internal IDs, permissions, roles → authorization flaw
- Email addresses, phone numbers → PII disclosure
- Financial data → financial disclosure
- Stack traces, file paths → information disclosure

### HTTPQL Queries

```httpql
# Large JSON responses (potential over-fetching)
req.host.eq:"TARGET" AND resp.raw.cont:"application/json" AND resp.length.gte:5000

# Compare sizes for user-type endpoints
req.host.eq:"TARGET" AND req.path.cont:"/users/" AND resp.code.eq:200

# Error responses (check for verbose errors)
req.host.eq:"TARGET" AND resp.code.gte:400 AND resp.length.gte:1000
```

### Impact Assessment

| Delta Pattern | What It Reveals | Priority |
|--------------|----------------|----------|
| Different fields for different target IDs (same auth) | IDOR — data varies by target, not requester | P2 |
| More fields than expected for current auth level | Broken access control — over-fetching | P2 |
| Verbose error vs generic error | Information disclosure | P3-P4 |
| Different error messages for similar inputs | Enumeration oracle | P3 |
| Auth response size varies with credential validity | Auth enumeration via size | P3 |

## Output Format

```
### Anomaly: [Title]
- Type: SIZE_DELTA
- Path: [method + path]
- Request IDs: [ID (status, size), ID (status, size)]
- Observation: [Size difference, what fields differ]
- Hypothesis: [What causes size variance]
- Priority: [P2 for authz, P3 for enumeration/disclosure]
- Recommended Specialist: [broken-access-control for authz, auth-credential for enumeration]
```
