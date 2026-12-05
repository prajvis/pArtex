# CORS Variance Analysis

## Detection Methodology

### Identifying CORS Responses

```httpql
# All responses with CORS headers
req.host.eq:"TARGET" AND resp.raw.cont:"Access-Control-Allow-Origin"

# Responses with credentials allowed
req.host.eq:"TARGET" AND resp.raw.cont:"Access-Control-Allow-Credentials: true"
```

### Variance Analysis

For each path with CORS headers, compare `Access-Control-Allow-Origin` (ACAO) values across requests:

**Safe patterns:**
- All responses: `ACAO: *` (but check `Allow-Credentials: true` — invalid with `*`)
- All responses: same fixed origin `ACAO: https://app.target.com`
- No ACAO header at all

**Anomalous patterns (flag):**
- ACAO changes between requests → origin reflection
- ACAO includes `null` → null origin attack possible
- ACAO matches request `Origin` exactly → reflection without validation
- ACAO with `Allow-Credentials: true` and reflected origin → full CORS misconfiguration

### Origin Reflection Detection

```
Request 15: Origin: https://app.target.com → ACAO: https://app.target.com
Request 23: Origin: https://evil.com → ACAO: https://evil.com
Request 31: Origin: null → ACAO: null
```

If ACAO reflects Origin, check:
1. Is `Access-Control-Allow-Credentials: true` present?
2. Does server validate origin? (Try `Origin: https://target.com.evil.com`)
3. Does `null` origin work? (Triggered via sandboxed iframes)

### Partial Validation Patterns

| Server Check | Bypass Origin | Why It Works |
|-------------|--------------|--------------|
| Prefix match: starts with `https://target.com` | `https://target.com.evil.com` | Attacker-controlled subdomain |
| Suffix match: ends with `target.com` | `https://eviltarget.com` | Different domain, same suffix |
| Contains: includes `target.com` | `https://evil.com/?target.com` | Origin contains string |
| Regex without anchors | `https://target.com.evil.com` | Missing `$` anchor |

### Impact Assessment

| CORS Configuration | Allow-Credentials | Impact | Priority |
|-------------------|------------------|--------|----------|
| Reflected origin | true | Full cross-origin data theft | P2 |
| Reflected origin | false | Limited (no cookies sent) | P4 |
| `null` accepted | true | iframe-based data theft | P2 |
| Partially validated | true | Depends on bypass availability | P2-P3 |
| Wildcard `*` | true | Invalid per spec, browser blocks | P4 (info) |

## Output Format

```
### Anomaly: [Title]
- Type: CORS_VARIANCE
- Path: [method + path]
- Request IDs: [ID (Origin → ACAO), ...]
- Observation: [What CORS headers vary and how]
- Hypothesis: [Type of CORS misconfiguration]
- Priority: [P2 for reflected + credentials, P3-P4 otherwise]
- Recommended Specialist: broken-access-control (CORS misconfiguration)
```
