# X-Forwarded-For IP Access Control Bypass

## Overview

Some applications and reverse proxies implement IP-based access control by reading `X-Forwarded-For` header than actual TCP source IP. Because `X-Forwarded-For` is client-controlled header, any external attacker can supply trusted IP value (such as `127.0.0.1`) to bypass restriction entirely. This vulnerability commonly exposes internal diagnostic and API schema endpoints that were intended to be reachable only from localhost or internal network ranges.

## Indicators of Vulnerability

- Restricted endpoints (e.g., `/status`, `/swagger.json`, `/health`, `/admin`) return 403 or 401 without any special headers
- application sits behind reverse proxy that appends or trusts `X-Forwarded-For`
- Adding `X-Forwarded-For: 127.0.0.1` to request changes response code to 200
- Error messages or server headers indicate application is checking IP allowlists
- access control is applied at application layer than at network/firewall layer

## Exploitation Methodology

1. Identify restricted endpoint — probe candidate paths such as `/status`, `/health`, `/swagger.json`, `/openapi.json`, `/debug`, `/metrics`, `/admin`
2. Send baseline request without any spoofing headers and confirm 403 or 401 response
3. Add `X-Forwarded-For: 127.0.0.1` and re-send — check whether response changes to 200
4. If first value is blocked, iterate through RFC 1918 ranges (`10.0.0.1`, `172.16.0.1`, `192.168.1.1`) and other loopback representations (`localhost`, `0.0.0.0`, `::1`)
5. Try alternative IP-forwarding headers if `X-Forwarded-For` alone is insufficient
6. Document all endpoints accessible via spoofed headers and enumerate exposed information

## Example Requests and Responses

### Probe API schema endpoint

```bash
# Baseline — confirm the endpoint is restricted without spoofing
curl -k https://target.example.com/swagger.json

# Bypass attempt — add X-Forwarded-For with loopback address
curl -k https://target.example.com/swagger.json \
  -H "X-Forwarded-For: 127.0.0.1"
```

### Probe health/status endpoint

```bash
# Baseline — expect 403/401
curl -k https://target.example.com/status

# Bypass — supply trusted IP in X-Forwarded-For
curl -k https://target.example.com/status \
  -H "X-Forwarded-For: 127.0.0.1"
```

### Alternative IP-forwarding headers

When `X-Forwarded-For: 127.0.0.1` is blocked or allowlist uses different trusted values, try full set:

```
X-Forwarded-For: 127.0.0.1
X-Forwarded-For: 10.0.0.1
X-Forwarded-For: 192.168.1.1
X-Real-IP: 127.0.0.1
True-Client-IP: 127.0.0.1
X-Client-IP: 127.0.0.1
Forwarded: for=127.0.0.1
```

## Validation and Impact Demonstration

- **API schema exposure** (`/swagger.json`, `/openapi.json`): successful bypass returns full OpenAPI/Swagger document exposing all internal endpoints, parameter names, authentication schemes, and data models — providing roadmap for further attack
- **Health/status endpoint exposure** (`/status`, `/health`, `/metrics`): reveals internal service topology, version strings, dependency health, and potentially environment variable names or hostnames
- **Generalisation**: once one IP-allowlisted endpoint is bypassed, enumerate sibling paths on same application — same header bypass typically applies to all of them

## Key Takeaways

- `X-Forwarded-For` is client-controlled header and must never be used as sole access control signal
- correct fix is to strip and re-set `X-Forwarded-For` at trusted proxy boundary so that client-supplied values never reach backend, or to enforce access control on actual TCP source IP
- Access control on sensitive endpoints should be enforced at network or firewall layer, not application layer, to eliminate header-spoofing as bypass vector
- Any endpoint returning 403 without WAF block page is worth probing — restriction may be implemented in application code that trusts client headers
