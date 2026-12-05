---
name: web-methodology
description: >
  Master web application testing methodology. Entry point for any web
  engagement: fingerprint, map, then route to the right vulnerability-class
  skill. Includes the lower-severity checklist (clickjacking, CORS, CRLF,
  open redirect, cache poisoning, host-header) that doesn't need its own skill.
  Triggers: web app pentest, web methodology, where do I start on this web app,
  web app testing checklist, OWASP testing, clickjacking, CORS misconfig,
  CRLF injection, open redirect, host header injection, web cache poisoning.
version: 1.0.0
action_class: active_attack
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---

# Web Application Testing Methodology

## Philosophy
A web app pentest is a routing problem. The skill is not "know every vuln" — it's "fingerprint fast, map the surface, then load the right vuln-class skill and go deep." Operators who skip the methodology run sqlmap on the login form and miss the IDOR in the API that owns the whole app.

Order of operations:
1. **Fingerprint** — server, framework, WAF, auth model. (Pairs with `recon-web-discovery`.)
2. **Map** — every route, parameter, input, role, and trust boundary.
3. **Route to depth** — pick the vuln-class skill(s) the surface justifies.
4. **Chain** — single findings are medium; chained findings are critical.

This skill owns steps 1–2 and the routing table. Deep exploitation lives in the `web-*` sibling skills.

---

## Phase 1 — Fingerprint

```bash
# Stack + WAF (see recon-web-discovery for depth)
whatweb -a3 https://<TARGET> -v
wafw00f https://<TARGET>
curl -sI https://<TARGET> | grep -iE 'server|x-powered|x-aspnet|set-cookie'

# TLS/SSL posture
testssl.sh https://<TARGET>
# nuclei tech-detect baseline
nuclei -u https://<TARGET> -tags tech,ssl,misconfig -severity info,low,medium
```

Capture: server software + version, app framework, WAF presence, auth mechanism (form/SSO/JWT/basic), session cookie type, API style (REST/GraphQL/SOAP).

---

## Phase 2 — Map the Surface

```bash
# Crawl + content discovery (full depth in recon-web-discovery)
katana -u https://<TARGET> -d 5 -jc -o crawl.txt
feroxbuster -u https://<TARGET> -x php,html,json -d 2

# Map every parameter — these are your injection points
cat crawl.txt | grep '?' | grep -oE '[?&][a-zA-Z0-9_]+=' | sort -u

# Authenticate (if creds provided) and re-crawl — auth'd surface is bigger
# Capture roles: test as each role to find access-control gaps later
```

Build a mental (or written) map: routes × parameters × HTTP methods × roles. Every cell is a candidate test.

---

## Phase 3 — Routing Table

| Signal observed | Load this skill |
|---|---|
| Parameter reaches a DB query / error reveals SQL | `web-injection-sqli` |
| Input reflected in HTML/JS/DOM | `web-xss` |
| App fetches a URL you control (webhook, preview, import) | `web-ssrf` |
| Input rendered in a template (`{{...}}`, error shows template engine) | `web-ssti` |
| `file=`, `page=`, `include=`, upload form | `web-file-inclusion-upload` |
| Login, 2FA, password reset, JWT, OAuth, session cookie | `web-auth-session` |
| Numeric/UUID IDs in URLs, role-gated features, `role=` params | `web-access-control-idor` |
| ViewState, serialized blobs, `O:`/`rO0`/`__VIEWSTATE`, Node app | `web-deserialization` |
| XML input, SOAP, SVG/Office/PDF upload | `web-xxe-injection` |
| `/api/`, `/graphql`, gRPC, WSDL | `web-api-graphql` |
| Shell-metacharacter sink, ping/lookup/convert feature | `web-injection-command` |
| WordPress/Drupal/Joomla/Magento detected | `web-cms-exploitation` |

When multiple signals fire, test in severity order: RCE-class (cmd/SSTI/deserialization/file-upload-RCE) → SQLi → SSRF → auth/access-control → XSS → the rest.

---

## Phase 4 — Lower-Severity Checklist (no dedicated skill)

Run these quick checks on every web app. Each is usually low/medium severity alone but valuable in chains and easy report wins.

### Clickjacking
```bash
# Missing X-Frame-Options / CSP frame-ancestors → framable
curl -sI https://<TARGET> | grep -iE 'x-frame-options|content-security-policy'
# PoC: <iframe src="https://<TARGET>"></iframe> — if it renders, report it
```

### CORS misconfiguration
```bash
# Reflected origin + credentials = account data theft
curl -s -I https://<TARGET>/api/data -H "Origin: https://evil.com" | grep -i 'access-control'
# Red flags: ACAO reflects arbitrary Origin AND ACAC: true
```

### Open redirect
```bash
# ?next=, ?url=, ?redirect=, ?return= → external domain
curl -sI "https://<TARGET>/login?next=https://evil.com" | grep -i location
# Chains into SSRF, OAuth token theft, phishing
```

### CRLF injection
```bash
# %0d%0a in reflected params → header injection / response splitting
curl -sI "https://<TARGET>/?q=test%0d%0aSet-Cookie:%20x=1"
```

### Host-header injection
```bash
# App trusts Host for password-reset links, cache keys, redirects
curl -s https://<TARGET>/reset -H "Host: evil.com" | grep -i evil
```

### Web cache poisoning / deception
```bash
# Unkeyed input reflected + cached → poison for all users
curl -s "https://<TARGET>/?cb=1" -H "X-Forwarded-Host: evil.com" -H "Pragma: no-cache"
# Cache deception: /account.php/nonexistent.css may cache authed page publicly
```

### Always-check headers
```bash
curl -sI https://<TARGET> | grep -iE 'strict-transport|x-content-type|referrer-policy|permissions-policy'
# Missing security headers = informational findings for the report appendix
```

---

## Pitfalls

1. **Running scanners before mapping wastes the engagement.** A blind nuclei/sqlmap sweep on an unmapped app misses the auth'd API surface where the real bugs are. Map first.

2. **Single-role testing misses access control.** The highest-severity web bugs (IDOR, privilege escalation) only appear when you test as role A against role B's objects. Always get/create at least two accounts.

3. **WAF present ≠ safe.** A WAF changes *how* you exploit (encoding, timing, chunking), not *whether* you can. Note it, adapt payloads, don't give up.

4. **Severity is about chains, not findings.** Open redirect alone = low. Open redirect + OAuth = account takeover = critical. Always ask "what does this unlock?"

5. **Client-side ≠ harmless.** DOM XSS, client-side prototype pollution, and client-side path traversal are real and often missed because they don't show in server logs or proxy history without DOM inspection.

6. **Don't trust the framework's "safe" reputation.** "It's Rails/Django, it's safe" — until mass assignment, an `eval`, or a deserialization sink says otherwise. Test the app, not the framework's reputation.

---

## OPSEC Notes

- **Noise:** active web testing is loud by nature — every payload is a logged request. Match aggression to engagement type (covert vs. announced).
- **Destructive payloads:** avoid `;DROP`, mass POST, or stored-XSS payloads that fire for real users on production. Use benign markers (`<b>test123</b>`, OOB callbacks to your own collaborator).
- **Stored payloads persist.** A stored XSS/SSTI test payload left in a production DB can fire weeks later for a real user. Track and clean up what you plant.
- **Rate:** automated fuzzing can DoS fragile apps. Throttle on production; full-speed only on lab/staging the client has designated.

---

## Detection Note (Blue Team)

What a defender sees: WAF alerts on payload signatures, spikes of 4xx/5xx from one source, anomalous parameter values, OOB DNS/HTTP callbacks (the clearest tell of SSRF/SSTI/blind-injection testing). A mature SOC correlates "one IP touching every parameter with metacharacters" instantly — covert web testing needs slow, distributed, encoded requests.

