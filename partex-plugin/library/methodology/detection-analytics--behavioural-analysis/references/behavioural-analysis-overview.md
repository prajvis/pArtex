# Behavioural Analysis Overview

## Core Concept

Single-request analysis: "Does this response contain vulnerability indicator?" Behavioural analysis: "Does this endpoint behave consistently across requests?"

Inconsistent behavior is signal. Same endpoint returning different status codes, different CORS headers, different sizes, or different timing for similar requests — one of those behaviors is wrong, and wrong one is usually exploitable.

## Why Cross-Request Analysis Matters

1. **Single-request**: "POST /login returned 200 OK"
 **Cross-request**: "POST /login returns 200 in 340ms for valid users and 401 in 45ms for invalid users — 8x timing difference is reliable enumeration oracle"

2. **Single-request**: "GET /api/profile has CORS headers"
 **Cross-request**: "GET /api/profile reflects whatever Origin sent, with credentials — any origin can steal user data"

3. **Single-request**: "GET /api/users/123 returned 200 with 0.8KB"
 **Cross-request**: "GET /api/users/123 returns 0.8KB but GET /api/users/456 returns 3.2KB — 4x size difference means some users get more data fields, likely authorization inconsistency"

## Five Anomaly Classes

### 1. Auth Inconsistency
Same auth endpoint returns different status codes for similar credentials. Indicates: session state races, backend inconsistency (different servers behind load balancer), credential enumeration.

### 2. CORS Variance
CORS headers vary between requests to same endpoint. Indicates: origin reflection without validation, partial validation, inconsistent CORS policy across backends.

### 3. Rate Limit Reset
Rate limit counters reset to maximum without enough elapsed time. Indicates: per-IP limiting trusting `X-Forwarded-For`, per-session limiting resetting on new cookies, faulty shared state.

### 4. Timing Anomaly
Same endpoint returns significantly different timing (>3x variance). Indicates: DB-backed conditional logic, blind injection, enumeration oracles, conditional heavy operations.

### 5. Response Size Delta
Same endpoint returns significantly different sizes (>20% variance) at same auth level. Indicates: conditional data inclusion, information disclosure on boundary conditions, different error verbosity, authorization inconsistency.

## Real-World Examples

**Timing Oracle (P3):** login endpoint took 200ms for valid usernames (DB lookup + bcrypt comparison) and 5ms for invalid usernames (early return). Automated enumeration confirmed 12,000 valid employee email addresses.

**CORS Reflection (P2):** API endpoint reflected any `Origin` in `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true`. PoC on `evil.com` could read authenticated user profile data cross-origin.

**Rate Limit Bypass (P2):** Login rate limiting was per-IP, tracked via `X-Forwarded-For`. Adding random value to this header on each request reset counter, enabling unlimited brute force from single IP.

**Response Size Delta (P2):** `GET /api/users/{id}` returned 800 bytes for regular users but 3200 bytes for admin users. Larger response included `internal_notes`, `permissions`, and `account_balance` fields — visible to any authenticated user who guessed admin's user ID.
