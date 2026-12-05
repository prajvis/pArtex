# Timing Anomaly Analysis

## Detection Methodology

### Building Timing Profiles

For each path group with 3+ requests, compute:
- **Mean**: Average roundtrip time
- **Median**: Middle value (less affected by outliers)
- **Std Dev**: Variance measure
- **Min/Max**: Extremes
- **Ratio**: `max / min` — key anomaly indicator

### Anomaly Thresholds

| Ratio (max/min) | Std Dev / Mean | Classification |
|-----------------|---------------|----------------|
| > 5x | > 0.8 | Strong anomaly — likely application-level |
| 3x - 5x | 0.5 - 0.8 | Moderate — investigate |
| < 3x | < 0.5 | Likely network variance — ignore |

### Filtering Out Noise

**Exclude:**
1. First request to any endpoint: cold start (DNS, TLS, connection) inflates timing.
2. Responses > 10 seconds: likely timeouts, not oracles.
3. Groups with < 3 requests: insufficient data.
4. CDN-cached responses: first request slow (origin), subsequent fast (cache). Check `CDN-Cache-Status` or `X-Cache`.

### Common Timing Oracle Patterns

#### 1. User Enumeration via Login
```
POST /api/auth/login (valid username, wrong password)   → 340ms (DB lookup + bcrypt compare)
POST /api/auth/login (invalid username)                  → 45ms  (early return, no DB lookup)
```

#### 2. Resource Enumeration
```
GET /api/users/123 (existing user)    → 120ms (DB fetch + serialization)
GET /api/users/999 (non-existing)     → 15ms  (early 404 return)
```

#### 3. Blind SQL Injection
```
GET /api/search?q=normal              → 80ms
GET /api/search?q=normal' AND SLEEP(5)--  → 5080ms
```

#### 4. Conditional Processing
```
POST /api/password-reset (valid email)     → 2100ms (generate token + send email)
POST /api/password-reset (invalid email)   → 30ms   (early return)
```

### HTTPQL Queries

```httpql
# Slow responses (>1 second)
req.host.eq:"TARGET" AND resp.roundtrip.gte:1000

# Very slow responses (>3 seconds — potential blind injection)
req.host.eq:"TARGET" AND resp.roundtrip.gte:3000

# Fast responses to auth endpoints (potential early returns)
req.host.eq:"TARGET" AND req.path.regex:"/(auth|login|reset)(/|$)" AND resp.roundtrip.lte:100
```

### Statistical Approach

```
1. Collect all roundtrip times: [340, 45, 380, 50, 340, 42]
2. Sort: [42, 45, 50, 340, 340, 380]
3. Compute:
   - Mean: 199ms
   - Median: 195ms
   - Std Dev: 165ms
   - Min: 42ms, Max: 380ms
   - Ratio: 380/42 = 9.0x
   - Std Dev / Mean: 0.83
4. Classification: Strong anomaly (9.0x ratio, 0.83 CV)
5. Partition: Fast cluster [42, 45, 50] avg=46ms vs Slow cluster [340, 340, 380] avg=353ms
6. Correlate: What differs between fast and slow requests?
```

### Impact Assessment

| Oracle Type | What It Enables | Priority |
|------------|----------------|----------|
| User enumeration (login) | Credential stuffing target list | P3 |
| User enumeration (password reset) | Account targeting | P3 |
| Resource enumeration (404 timing) | ID discovery for IDOR | P3 |
| Blind SQL injection | Data extraction | P1-P2 |
| Blind command injection | RCE | P1 |

## Output Format

```
### Anomaly: [Title]
- Type: TIMING_ANOMALY
- Path: [method + path]
- Request IDs: [ID (Xms), ID (Xms), ...]
- Observation: [Statistical summary — ratio, clusters, what correlates with timing]
- Hypothesis: [What causes the timing difference]
- Priority: [P1 for injection, P3 for enumeration]
- Recommended Specialist: [auth-credential for enumeration, injection-* for injection]
```
