---
name: hidden-parameters
description: "Discover/exploit hidden HTTP params → access control bypass, privesc, debug features. Use when fuzzing undocumented query/body/header params, debug/admin features via hidden params, 404 vs 405 reveals endpoints, HTTP verb tampering, JS source mining."
---

# Hidden Parameters

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Audit web apps for undocumented HTTP params affecting app behavior — use automated fuzzing, JS source analysis, historical URL mining to uncover params that enable debug modes, admin features, or bypass access controls.

## Caido HTTPQL Presets

Pre-imported preset aliases surface this skill's attack surface, detection signals, and exploitability markers in Caido HTTP history. See [references/caido-httpql-presets.md](references/caido-httpql-presets.md) for alias inventory. Query with `preset:"<alias>"` in Caido HTTPQL panel.

## Directory Structure

```
hidden-parameters/
├── SKILL.md
├── references/
│   ├── hidden-parameters-overview.md    # Attack surface, fuzzing methodology, tools, wordlists
│   └── admin-endpoint-guessing-verb-tampering.md  # 404 vs 405 response code fingerprinting to discover hidden admin endpoints; HTTP verb tampering; common admin endpoint patterns; error message parameter disclosure
└── scripts/
    └── README.md
```

## References

- [Hidden Parameters Overview](references/hidden-parameters-overview.md) — Attack surface, parameter brute-forcing methodology, historical discovery techniques, tool reference
- [Admin Endpoint Discovery via 404/405 Fingerprinting & Verb Tampering](references/admin-endpoint-guessing-verb-tampering.md) — Distinguish hidden endpoints from non-existent: 405 (Method Not Allowed) confirms route exists while 404 doesn't; HTTP verb tampering (GET→POST→PUT) changes response codes; common admin endpoint patterns; error messages reveal undocumented params

## Penetration Test Workflow

### Phase 1: Reconnaissance

1. **Enum visible params** — Capture all observed params across app using Caido; note every URL query param, POST body field, JSON key, cookie value in scope
2. **Mine JS source files** — Review all `.js` files loaded by app for param names, API paths, commented-out fields that may not appear in UI. Use browser DevTools Sources tab or jxscout (Caido plugin that auto-captures, decompiles, indexes all JS including source maps and webpack chunks)
3. **Query historical URLs** — Use `waymore` to retrieve archived URLs with params that may still be active:
    ```bash
    waymore -i target.com -mode U -oU urls.txt && grep '?' urls.txt | sort -u
    ```
4. **Review API documentation** — Check for Swagger/OpenAPI specs, `/api/docs`, `/swagger-ui.html`, or Postman collections that expose undocumented params

### Phase 2: Enumeration

5. **Run Caido ParamFinder plugin** — Right-click target requests in Caido and run "Guess params" using Caido ParamFinder plugin; enable header, URL, body guessing modes
6. **Run Arjun for automated discovery** — Fuzz URL and POST params against discovered endpoints:
    ```bash
    arjun -u https://target.com/api/endpoint
    arjun -u https://target.com/api/endpoint -m POST
    ```
7. **Run xnLinkFinder for passive param discovery from JS** — Extract param names from JS files before active fuzzing:
    ```bash
    pip3 install xnLinkFinder
    xnLinkFinder -i https://target.com -op params.txt
    arjun -u https://target.com/api/endpoint -w params.txt
    ```
8. **Test header-based params** — Inject override headers some frameworks honor: `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`, `X-HTTP-Method-Override`
9. **Test cache-buster params** — Add random params (e.g., `?cb=12345`) to bypass caching layers and observe whether behavior changes indicate parameter processing

### Phase 3: Exploitation

10. **Probe discovered params for impact** — For each discovered param, test: boolean toggles (`debug=true`, `admin=1`, `test=true`), role escalation (`role=admin`), feature flags (`feature=beta`), user ID substitution
11. **Test access control bypass** — Supply params that reference other users' resources (IDOR via hidden `userId`, `accountId`, or `tenantId` params)
12. **Enable debug/admin modes** — Attempt params commonly used for debug interfaces: `debug`, `verbose`, `trace`, `internal`, `preview`, `staging`
13. **Check for parameter-based output format changes** — Test `format=json`, `output=xml`, `response=full` to uncover alternate response modes that may leak sensitive data

### Phase 4: Documentation and Reporting

14. **Document each discovered param** — Record param name, endpoint, discovery method, value tested, resulting impact. Note whether param was entirely undocumented or merely not exposed in UI

> **Adapt to context.** Methodology is preferred starting framework, not rigid checklist. If you have target-specific knowledge — architecture, framework, observed behaviour, prior findings — use that context to re-prioritise, skip irrelevant steps, or modify techniques. If documented techniques and references yield no results, step back and reason about target: what is its specific tech stack, what unusual behaviours have you observed, and what untested attack variations could apply to this vuln class? Generate and test those hypotheses before concluding.

---

## Key Techniques

| Technique | Tool/Method | Notes |
|-----------|-------------|-------|
| Automated parameter fuzzing | Arjun, xnLinkFinder, Caido ParamFinder plugin | Use with large Arjun/samlists wordlists |
| JS source mining | Browser DevTools, grep JS files | Uncovers param names in dead code paths |
| Historical URL analysis | waymore, ParamSpider | Finds params removed from UI but still functional |
| Header parameter injection | X-Original-URL, X-Rewrite-URL | Some frameworks route based on these headers |
| Boolean flag discovery | debug=true, admin=1, test=true | Often unlocks extra functionality or error detail |
| IDOR via hidden ID params | userId=, accountId=, tenantId= | Bypasses access control when ID never shown |
| Format override | format=json, output=xml | May reveal extra fields or bypass content filtering |
| Credential masking bypass parameters | Test `format=plain`, `format=raw`, `masked=false`, `encryption_mode=plain`, `show_password=true`, `raw=1` on endpoints returning masked credentials (`***`, `****`) | API features removed from UI may remain active; disables server-side masking to expose plaintext secrets |
| JSON duplicate key parser differential | Send JSON with duplicate keys containing different values — `{"role":"user","role":"admin"}` | Frontend and backend parsers may disagree on which value wins (first vs last); bypasses frontend validation while injecting hidden parameter values into backend processing |

## Error Signals

| Signal | Meaning | Action |
|--------|---------|--------|
| Response size or structure changes with new param | Param is being processed | Enum valid values for that param |
| `400 Bad Request` with "unknown parameter" message | Server validates param names | Confirms param inventory — try variations |
| Different HTTP status code (200 vs 403/404) on same endpoint with added param | Param affects routing or access control | Investigate for access control bypass |
| Additional JSON keys appear in response | Hidden output params exist | Map full response schema to identify data leakage |
