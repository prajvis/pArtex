# Rate Limit Reset Detection

## Detection Methodology

### Identifying Rate-Limited Endpoints

```httpql
# Responses with standard rate limit headers
req.host.eq:"TARGET" AND (resp.raw.cont:"X-RateLimit" OR resp.raw.cont:"RateLimit-" OR resp.raw.cont:"Retry-After")

# 429 Too Many Requests responses
req.host.eq:"TARGET" AND resp.code.eq:429
```

### Common Rate Limit Header Formats

| Header | Meaning | Example |
|--------|---------|---------|
| `X-RateLimit-Limit` | Max requests in window | `100` |
| `X-RateLimit-Remaining` | Requests left in window | `42` |
| `X-RateLimit-Reset` | Window reset timestamp | `1609459200` |
| `RateLimit-Limit` | IETF draft standard | `100` |
| `RateLimit-Remaining` | IETF draft standard | `42` |
| `RateLimit-Reset` | IETF draft standard | `60` (seconds) |
| `Retry-After` | Seconds until retry allowed | `30` |

### Counter Tracking

For each rate-limited path, extract `Remaining` counter from sequential requests:

```
Request 101: X-RateLimit-Remaining: 97
Request 102: X-RateLimit-Remaining: 96
Request 103: X-RateLimit-Remaining: 95
Request 104: X-RateLimit-Remaining: 100  ← RESET without enough elapsed time
```

**Normal reset:** Counter goes to max at window boundary (e.g., every 60 seconds).

**Anomalous reset:** Counter jumps back to max between consecutive requests within same window — something in request changed rate limit bucket.

### Reset Trigger Identification

| Changed Property | Bypass Mechanism | Prevalence |
|-----------------|-----------------|------------|
| `X-Forwarded-For` added/changed | Per-IP limit trusting proxy header | Common |
| `X-Real-IP` added/changed | Per-IP limit trusting proxy header | Common |
| `X-Originating-IP` added/changed | Per-IP limit trusting proxy header | Less common |
| `User-Agent` changed | Per-UA rate limiting | Uncommon |
| Session cookie removed | Per-session limit, new session = new bucket | Common |
| Auth token changed | Per-user limit, different user = new bucket | Expected |
| API version changed (`/v1/` → `/v2/`) | Per-path limit, different path = new bucket | Common |
| HTTP method changed (GET → POST) | Per-method rate limiting | Uncommon |
| Query parameter added (`?_=timestamp`) | Cache-busting affects rate limit key | Rare |

### Verification Steps

1. Read headers of request before reset and resetting request.
2. Confirm only suspected trigger changed.
3. If `X-Forwarded-For` is trigger: test with sequential values (`127.0.0.1`, `127.0.0.2`, etc.).
4. If session cookie: test with no cookies vs fresh cookies.
5. Count: how many additional requests does reset allow?

### Impact Assessment

| Endpoint Type | Impact of Bypass | Priority |
|--------------|-----------------|----------|
| Login/auth | Credential brute force | P2 |
| Password reset | Reset token brute force | P2 |
| MFA/2FA | Code brute force (4-6 digit codes) | P1-P2 |
| API (general) | Resource exhaustion / scraping | P3-P4 |
| Registration | Mass account creation | P3 |

## Output Format

```
### Anomaly: [Title]
- Type: RATE_LIMIT_RESET
- Path: [method + path]
- Request IDs: [ID (Remaining: N), ID (Remaining: N), ID (Remaining: N reset)]
- Observation: [Counter values and what changed]
- Hypothesis: [What manipulation resets the counter]
- Priority: [P1-P2 for auth, P3-P4 for general]
- Recommended Specialist: brute-force-rate-limit-bypass
```
