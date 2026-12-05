---
name: behavioural-analysis
description: "Cross-request heuristics from Caido HTTP for behavioural fault lines — inconsistent endpoints. Auth status variance, CORS inconsistency, rate limit resets, timing anomalies, response size deltas. Intelligence-analyst Pass 4. Output: DISPATCH/ENRICH/GAPS."
tags: [methodology, intelligence]
---

# Behavioural Analysis — Cross-Request Anomaly Detection

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**


> "A single request tells you what the server does. Two requests to the same endpoint tell you what the server assumes. When those assumptions don't line up, you've found the fault line."

Passive single-request analysis finds what each response reveals individually. Behavioural analysis finds what **patterns across requests** reveal — inconsistencies indicating broken assumptions, misconfigured controls, or logic flaws.

This skill defines five anomaly detection patterns. Each uses cross-request heuristics: comparing multiple requests to same endpoint (or endpoint group) to find divergent behavior suggesting exploitable conditions.

---

## Caido HTTPQL Presets

Pre-imported preset aliases surface this skill's attack surface, detection signals, and exploitability markers in Caido HTTP history. See [references/caido-httpql-presets.md](references/caido-httpql-presets.md) for alias inventory. Query with `preset:"<alias>"` in Caido HTTPQL panel.

## THE FIVE ANOMALY CLASSES

| # | Class | What It Detects | Impact If Exploitable |
|---|-------|----------------|----------------------|
| 1 | **Auth Inconsistency** | Same auth endpoint returns different status codes for similar credentials | Account enumeration, race conditions, auth bypass |
| 2 | **CORS Variance** | CORS headers vary based on origin but don't fully validate | Cross-origin data theft, CSRF bypass |
| 3 | **Rate Limit Reset** | Rate limit counters reset on header manipulation | Brute force, credential stuffing |
| 4 | **Timing Anomaly** | Response times vary significantly for same endpoint | Timing oracles for enumeration, blind injection |
| 5 | **Response Size Delta** | Response sizes differ for same endpoint/parameters | Information disclosure, conditional data leakage |

---

## TOKEN BUDGET

Behavioural analysis runs during Pass 4 of intelligence-analyst methodology. Primarily uses data already gathered in Passes 1-2 (surface map, headers).

| Resource | Budget | Notes |
|----------|--------|-------|
| Additional headers-only reads | 10 max | Only for verifying anomalies detected from Pass 1/2 data |
| Additional body reads | 5 max | Only for response size delta confirmation |
| Reasoning | No limit | Use extended thinking for pattern detection |

**Rule:** Do NOT re-query entire host's traffic. Use Surface Map and headers data already in context from earlier passes.

---

## METHODOLOGY

### Step 1: Build Request Groups

Group all requests from Surface Map (Pass 1) by normalized path pattern:

**Normalization:**
- Collapse numeric path segments: `/users/123` → `/users/{id}`
- Collapse UUID segments: `/users/abc-123-def` → `/users/{id}`
- Preserve query parameter keys but collapse values: `/search?q=foo` → `/search?q={val}`
- Keep method as part of group key: `GET /api/users` and `POST /api/users` are separate groups

**For each group, record from Pass 1/2 data:**
- All request IDs in group
- Status codes per request
- Response sizes per request (from Content-Length or search metadata)
- Roundtrip times per request
- Notable headers per request (CORS, rate-limit, auth, cache)

**Minimum group size:** Only analyze groups with 2+ requests. Single-request groups cannot show variance.

### Step 2: Auth Inconsistency Detection

**Target:** Auth-related path groups (`/auth`, `/login`, `/oauth`, `/token`, `/session`, `/password`, `/register`, `/verify`)

**Detection algorithm:**
1. For each auth path group, collect all (status_code, response_size) pairs
2. If same path has both 2xx and 4xx responses: flag as potential inconsistency
3. Read headers for divergent pair (`get REQUEST_ID --headers-only`)
4. Compare:
   - Are request methods same?
   - Are auth headers/cookies present in both?
   - Do response headers differ (Set-Cookie present vs absent)?
5. If credentials similar but status codes differ: auth state inconsistency
6. If same credentials produce different results over time: race condition or state bug

**Output per anomaly:**
```
### Anomaly: Auth Status Variance on /api/auth/login
- Type: AUTH_INCONSISTENCY
- Path: POST /api/auth/login
- Request IDs: [42 (200, 340ms, 1.8KB), 67 (401, 45ms, 0.2KB), 89 (200, 380ms, 1.8KB)]
- Observation: Same login endpoint returns 200 and 401. The 401 response is significantly faster (45ms vs 340ms), suggesting valid credentials trigger a database lookup while invalid ones are rejected early.
- Hypothesis: Timing oracle for credential enumeration. The 10x response time difference reliably distinguishes valid from invalid usernames.
- Priority: P3
- Recommended Specialist: auth-credential
```

### Step 3: CORS Variance Detection

**Target:** All path groups where any request has `Access-Control-Allow-Origin` in response.

**Detection algorithm:**
1. From Pass 2 headers data, find all requests with CORS response headers
2. Group by path and compare `Access-Control-Allow-Origin` values:
   - All same value (e.g., `*` or fixed origin) → no anomaly
   - Different values across requests → potential origin reflection
3. If variance detected, check:
   - Does `Access-Control-Allow-Credentials: true` appear with reflected origins?
   - Do reflected origins include full request `Origin` header value?
   - Does `null` origin get reflected?
4. If origins reflected but not fully validated: CORS misconfiguration

**Output per anomaly:**
```
### Anomaly: CORS Origin Reflection on /api/v1/user/profile
- Type: CORS_VARIANCE
- Path: GET /api/v1/user/profile
- Request IDs: [15 (Origin: https://app.target.com → ACAO: https://app.target.com), 23 (Origin: https://evil.com → ACAO: https://evil.com)]
- Observation: The Access-Control-Allow-Origin header reflects the request Origin value. Both requests include Access-Control-Allow-Credentials: true.
- Hypothesis: Origin is reflected without validation. Any origin can read authenticated responses cross-origin — full CORS misconfiguration.
- Priority: P2
- Recommended Specialist: client-side (cors-misconfiguration)
```

### Step 4: Rate Limit Reset Detection

**Target:** Path groups where any request has `X-RateLimit-*`, `RateLimit-*`, or `Retry-After` response headers.

**Detection algorithm:**
1. From Pass 2 headers data, find all requests with rate limit headers
2. For each rate-limited path, track `remaining` counter across sequential requests
3. Flag if counter resets without sufficient elapsed time:
   - Counter goes from 2 → 100 between consecutive requests
   - Counter resets after request with different `X-Forwarded-For` or `User-Agent`
   - Counter resets after removing cookie or changing auth token
4. If reset detected, identify what changed between resetting request and prior one
5. Read headers of reset pair to confirm trigger

**Output per anomaly:**
```
### Anomaly: Rate Limit Reset via X-Forwarded-For on /api/auth/login
- Type: RATE_LIMIT_RESET
- Path: POST /api/auth/login
- Request IDs: [101 (X-RL-Remaining: 3), 102 (X-RL-Remaining: 2), 103 (X-RL-Remaining: 100)]
- Observation: Rate limit remaining counter jumped from 2 to 100. Request 103 includes X-Forwarded-For header not present in 101-102.
- Hypothesis: Rate limiting is per-IP and trusts X-Forwarded-For. Rotating this header resets the counter, enabling unlimited login attempts.
- Priority: P2
- Recommended Specialist: auth-credential (brute-force-rate-limit-bypass)
```

### Step 5: Timing Anomaly Detection

**Target:** All path groups with 3+ requests (need statistical significance).

**Detection algorithm:**
1. For each path group, compute:
   - Mean roundtrip time
   - Standard deviation
   - Min and max roundtrip
2. Flag paths where: `max / min > 3` (3x timing difference) AND `stddev > 0.5 * mean`
3. For flagged paths, identify what differs between fast and slow requests:
   - Different request bodies? (valid vs invalid input → database lookup oracle)
   - Different auth state? (authenticated hits cache, unauthenticated hits DB)
   - Different query parameters? (specific values trigger expensive operations)
4. Read headers of fastest and slowest request in group to compare

**Filtering out noise:**
- Ignore first request in any group (cold start / DNS resolution)
- Ignore requests with roundtrip > 10s (likely timeouts, not timing oracles)
- Require at least 3 requests in group for statistical validity

**Output per anomaly:**
```
### Anomaly: Timing Oracle on /api/auth/reset-password
- Type: TIMING_ANOMALY
- Path: POST /api/auth/reset-password
- Request IDs: [200 (45ms), 201 (890ms), 202 (52ms), 203 (920ms)]
- Observation: Requests with existing email addresses (201, 203) take ~900ms. Requests with non-existent emails (200, 202) take ~50ms. The 18x difference is consistent.
- Hypothesis: Valid email triggers password reset flow (email lookup + token generation + email send). Invalid email returns immediately. This is a reliable user enumeration oracle.
- Priority: P3
- Recommended Specialist: auth-credential
```

### Step 6: Response Size Delta Detection

**Target:** Path groups where same endpoint returns significantly different response sizes.

**Detection algorithm:**
1. For each path group, collect response sizes (from Content-Length or search metadata)
2. Compute variance: if `max_size / min_size > 1.2` (>20% difference), flag group
3. For flagged groups, compare request details:
   - Same auth level, different sizes? → conditional data inclusion (information disclosure)
   - Different auth levels, different sizes? → expected, but check if low-auth gets partial data
   - Same parameters, different sizes? → server-side caching or state-dependent response
4. Read truncated bodies (`--max-body-chars 3000`) of smallest and largest responses
5. Diff response structures to identify what data present in larger response but absent in smaller one

**Output per anomaly:**
```
### Anomaly: Response Size Variance on /api/v1/users/{id}
- Type: SIZE_DELTA
- Path: GET /api/v1/users/{id}
- Request IDs: [50 (200, 0.8KB), 51 (200, 3.2KB)]
- Observation: Request 50 (for user ID 123) returns 0.8KB. Request 51 (for user ID 456) returns 3.2KB. Both are 200 OK with the same auth. The larger response includes additional fields: internal_notes, account_balance, and permissions array.
- Hypothesis: Response includes admin-only fields when the target user has admin role. The current user's auth level doesn't gate the response — IDOR with information disclosure.
- Priority: P2
- Recommended Specialist: access-control (broken-access-control)
```

---

## EXPLOITATION DECISION TREE

| Anomaly Pattern | Hypothesis | Specialist | Priority |
|----------------|------------|------------|----------|
| Auth endpoint: 200 and 4xx for similar requests | Auth state inconsistency / race condition | auth-credential | P2-P3 |
| Auth endpoint: fast vs slow responses for valid/invalid input | Timing oracle for enumeration | auth-credential | P3 |
| CORS headers vary per request with credentials | Origin validation flaw → cross-origin data theft | client-side (cors-misconfiguration) | P2 |
| Rate limit counter resets when headers change | Header-based rate limit bypass → brute force | auth-credential (brute-force-rate-limit-bypass) | P2 |
| Same path, >3x timing difference | Database-backed timing oracle | auth-credential / access-control (business-logic-errors) | P3 |
| Same path, >20% response size variance with same auth | Conditional data inclusion → information disclosure | access-control (broken-access-control) | P2 |
| Error responses: different sizes for similar inputs | User/resource enumeration via error messages | auth-credential | P3 |

## FALSE POSITIVE CONSIDERATIONS

- **Network jitter**: Timing variance of <2x on single pair may be network noise. Require 3+ requests and consistent patterns.
- **CDN caching**: First request slow (cache miss), subsequent fast (cache hit). Expected, not timing oracle.
- **Different request bodies**: Response size naturally varies if request asks for different data. Only flag when request is same (or nearly same) and response differs.
- **Auth-gated features**: Authenticated requests naturally return more data than unauthenticated ones. Only flag size deltas at SAME auth level.
- **Rate limit window rotation**: Rate limits resetting at top of hour/minute is expected. Only flag resets triggered by header changes.

---

## TECHNIQUE REFERENCE INDEX

| Reference | Covers |
|-----------|--------|
| [behavioural-analysis-overview.md](references/behavioural-analysis-overview.md) | Core concept, five anomaly classes, real-world examples |
| [auth-inconsistency-detection.md](references/auth-inconsistency-detection.md) | Auth status code variance, credential enumeration, race conditions |
| [cors-variance-analysis.md](references/cors-variance-analysis.md) | Origin reflection detection, CORS misconfiguration patterns |
| [rate-limit-reset-detection.md](references/rate-limit-reset-detection.md) | Header-based bypass, IP rotation, counter reset triggers |
| [timing-anomaly-analysis.md](references/timing-anomaly-analysis.md) | Statistical timing analysis, database-backed oracles, noise filtering |
| [response-size-delta-analysis.md](references/response-size-delta-analysis.md) | Conditional data leakage, boundary condition detection, diff methodology |

## CAIDO HTTPQL PRESETS

| Preset | Purpose |
|--------|---------|
| `beh-detect-anomalies` | Combined preset for anomaly-prone traffic patterns |
