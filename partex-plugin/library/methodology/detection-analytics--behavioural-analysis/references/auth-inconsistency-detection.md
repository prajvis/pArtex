# Auth Inconsistency Detection

## Detection Methodology

### Identifying Auth Endpoints

Auth-related paths to monitor:
- `/auth/*`, `/login`, `/signin`, `/signup`, `/register`
- `/oauth/*`, `/token`, `/authorize`, `/callback`
- `/password/*`, `/reset`, `/forgot`, `/change-password`
- `/mfa/*`, `/2fa`, `/verify`, `/confirm`
- `/session/*`, `/logout`, `/signout`
- Any endpoint with `Authorization` or session cookie headers

### HTTPQL Queries for Auth Traffic

```httpql
# All auth endpoint traffic
req.host.eq:"TARGET" AND req.path.regex:"/(auth|login|signin|signup|register|oauth|token|password|reset|mfa|verify|session)(/|$)"

# Auth failures only
req.host.eq:"TARGET" AND req.path.regex:"/(auth|login|signin)(/|$)" AND resp.code.gte:400 AND resp.code.lte:403

# Auth successes only
req.host.eq:"TARGET" AND req.path.regex:"/(auth|login|signin)(/|$)" AND resp.code.gte:200 AND resp.code.lt:300
```

### Variance Analysis

For each auth path group, build response profile:

```
Path: POST /api/auth/login
  Request 42: 200, 1.8KB, 340ms, Set-Cookie: session=abc123
  Request 67: 401, 0.2KB, 45ms, no Set-Cookie
  Request 89: 200, 1.8KB, 380ms, Set-Cookie: session=def456
  Request 95: 403, 0.3KB, 50ms, no Set-Cookie
```

**Anomaly indicators:**
- Mixed 200/401/403 status codes on same path → credential-dependent response
- Timing gap between success and failure → enumeration oracle (see timing-anomaly-analysis.md)
- Different response sizes for failures → error message variance (valid vs invalid user)
- Set-Cookie only on success → standard, but check if session token is predictable

### Race Condition Detection

Same credentials producing different results (200 then 401 then 200) may indicate:
- Session state race: concurrent logins producing inconsistent state
- Backend inconsistency: different servers with different auth databases
- Token expiration mid-test

**Test approach:** Send 5 identical login requests rapidly; check if all return same status code. Variance = race condition candidate.

### Enumeration via Response Differences

| Property | Valid Username | Invalid Username | Exploitable? |
|----------|--------------|-----------------|--------------|
| Status code | 401 | 401 | No (same) |
| Response time | 340ms | 45ms | Yes — timing oracle |
| Response size | 0.3KB | 0.2KB | Yes — size oracle |
| Error message | "Invalid password" | "User not found" | Yes — direct enumeration |
| Response headers | `X-Auth-Attempts: 3` | No header | Yes — header oracle |

Any difference between valid-username-wrong-password and invalid-username responses enables enumeration.

## Output Format

```
### Anomaly: [Title]
- Type: AUTH_INCONSISTENCY
- Path: [method + path]
- Request IDs: [ID (status, time, size), ...]
- Observation: [What was observed]
- Hypothesis: [What this suggests]
- Priority: [P2 for auth bypass/race, P3 for enumeration]
- Recommended Specialist: auth-credential
```
