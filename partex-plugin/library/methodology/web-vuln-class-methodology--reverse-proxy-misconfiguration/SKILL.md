---
name: reverse-proxy-misconfiguration
description: "Test reverse proxy misconfig — Nginx alias traversal, off-by-slash, X-Forwarded-For ACL spoofing, Caddy template injection, ESI injection, Cloudflare cross-tenant WAF bypass, proxy SSRF. Use on Nginx, Apache, Caddy; 403/401 path bypass."
tags: [worker]
---

# Reverse Proxy Misconfiguration

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Reverse proxy misconfigs arise when proxy + app backend disagree on request interpretation — gaps in access control, path normalization, header trust, routing. Enables file disclosure, IP-allowlist bypass, SSRF, WAF evasion, account takeover, and severe cases pre-auth RCE via chained proxy parsing differentials.

## Reconnaissance & Detection

- **Identify proxy layer**: check `Server`, `Via`, `X-Cache`, `X-Varnish`, `CF-Ray`, `X-Served-By`, `X-Akamai-*` response headers
- **Map access-controlled paths**: enumerate endpoints returning 403/401 from proxy vs backend — gaps = bypassable ACL rules
- **Check IP-conditional behavior**: test whether admin panels, internal APIs, rate limits behave differently for different apparent client IPs
- **Detect ESI processing**: inject `aaa<!--esi-->bbb<!--esx-->ccc` into reflected params — response shows `aaabbb<!--esx-->ccc` → surrogate processing ESI
- **Identify Cloudflare protection**: `cf-ray` + `server: cloudflare` headers; try direct origin IP connection to detect IP-only trust
- **Detect cloud parent domains**: check if cloud service hostnames (`*.amazonaws.com`, `*.azureapi.net`) share parent domain not in PSL
- **Nginx static analysis**: run `gixy` or `Kyubi` against Nginx config for `alias_traversal` and `add_header_multiline` findings
## Caido HTTPQL Presets

Pre-imported preset aliases surface this skill's attack surface, detection signals, and exploitability markers in Caido HTTP history. See [references/caido-httpql-presets.md](references/caido-httpql-presets.md) for alias inventory. Query with `preset:"<alias>"` in Caido HTTPQL panel.

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|-------------------------|-----------|-----------|
| Nginx `location` + `alias` — `location` missing trailing slash | Off-by-slash alias traversal: request `/prefix../target` | [reverse-proxy-misconfiguration-overview.md](references/reverse-proxy-misconfiguration-overview.md) |
| Global `root` directive, no `location /` block | Missing root location: request `/nginx.conf` at server root | [reverse-proxy-misconfiguration-overview.md](references/reverse-proxy-misconfiguration-overview.md) |
| Endpoint returns 403 → 200 with `X-Forwarded-For: 127.0.0.1` | X-Forwarded-For IP ACL bypass | [x-forwarded-for-ip-acl-bypass.md](references/x-forwarded-for-ip-acl-bypass.md) |
| Caddy server with `templates` directive; user input reflected | Caddy template injection: `{{readFile "/etc/passwd"}}`, `{{env "VAR"}}` | [reverse-proxy-misconfiguration-overview.md](references/reverse-proxy-misconfiguration-overview.md) |
| Apache HTTP Server < 2.4.60 with `mod_rewrite` | Apache %3F truncation ACL bypass, DocumentRoot escape, handler confusion RCE | [apache-confusion-attacks.md](references/apache-confusion-attacks.md) |
| Apache mod_proxy present (< 2.4.54); backend makes IP-based trust decisions | Hop-by-hop `Connection: X-Forwarded-For` strips forwarding headers | [apache-mod-proxy-hop-by-hop-forwarded-header-stripping-cve-2022-31813.md](references/apache-mod-proxy-hop-by-hop-forwarded-header-stripping-cve-2022-31813.md) |
| Nginx exact-match ACL (`location = /path { deny all }`) + Node.js/Flask/Spring backend | Nginx ACL bypass via backend trim char inconsistencies (`\xA0`, `\x85`, `;`) | [nginx-trim-inconsistency-acl-bypass.md](references/nginx-trim-inconsistency-acl-bypass.md) |
| Backend proxy code concatenates `SITE_NAME + path` without trailing slash | SSRF via `@` (Flask) or `;@` (Spring) path prefix injection | [nginx-trim-inconsistency-acl-bypass.md](references/nginx-trim-inconsistency-acl-bypass.md) |
| AWS WAF blocking patterns in request headers; Node.js backend | AWS WAF bypass via HTTP/1.1 header line folding (`\x09` continuation) | [nginx-trim-inconsistency-acl-bypass.md](references/nginx-trim-inconsistency-acl-bypass.md) |
| `X-Cache`, `Via`, `Surrogate-Control` headers; reflected user input in response body | ESI injection: SSRF, HttpOnly cookie theft, XSS, CRLF, DoS | [esi-injection-ssrf-xss-cookie-theft.md](references/esi-injection-ssrf-xss-cookie-theft.md) |
| Target uses Cloudflare; origin IP discoverable via DNS history or non-proxied subdomains | Cross-tenant WAF bypass via shared Authenticated Origin Pull cert or IP allowlist | [cloudflare-cross-tenant-waf-bypass.md](references/cloudflare-cross-tenant-waf-bypass.md) |
| Cloud service on shared parent domain not in the PSL; attacker controls a sibling subdomain | Cookie tossing + session fixation → cloud service account takeover | [cloud-psl-cookie-tossing-session-fixation.md](references/cloud-psl-cookie-tossing-session-fixation.md) |
| Two subdomains share IP + wildcard TLS cert; proxy does first-request routing | HTTP/3 connection contamination: XSS on weak subdomain contaminates sibling | [http3-connection-contamination-first-request-routing.md](references/http3-connection-contamination-first-request-routing.md) |
| Application embeds user data in inline JS; load balancer routes by session cookie | Cross-user data leak: remove session cookie → other user's data returned | [load-balancer-missing-cookie-user-data-leak.md](references/load-balancer-missing-cookie-user-data-leak.md) |
| Reverse proxy forwards Host header upstream; Host header not validated | Reverse proxy misrouting via Host manipulation, absolute URL, `@` path, port confusion | [reverse-proxy-misrouting-host-header-ssrf.md](references/reverse-proxy-misrouting-host-header-ssrf.md) |
| Java application (Tomcat) behind WAF + reverse proxy; WAF doesn't URL-decode paths | WAF bypass via URL-encoded `%2e%2e%3b` + Tomcat semicolon normalization + deserialization | [waf-bypass-url-encoding-semicolon-path-deserialization.md](references/waf-bypass-url-encoding-semicolon-path-deserialization.md) |
| Protected path returns 403; multiple layers identified (CDN → WAF → proxy → app) | Systematic URL parser differential testing: double encoding, semicolons, Unicode, backslash | [url-parser-differential-methodology.md](references/url-parser-differential-methodology.md) |
| WAF passes request but backend resolves to different path (e.g., `/api/../admin` → `/admin`) | Path normalization disagreement between WAF and application — traversal bypass | [url-parser-differential-methodology.md](references/url-parser-differential-methodology.md) |
| Windows/IIS backend behind Unix-based proxy or WAF | Backslash path separator + case insensitivity + trailing dot/space differential | [url-parser-differential-methodology.md](references/url-parser-differential-methodology.md) |

## Methodology

1. **Identify proxy stack** — fingerprint via response headers (`Server`, `Via`, `X-Cache`, `CF-Ray`). Note vendor + version; determines applicable techniques.
2. **Enumerate access-controlled paths** — request `/swagger.json`, `/openapi.json`, `/status`, `/health`, `/metrics`, `/admin`, `/internal/*`, any 403-returning paths. Record baseline without spoofed headers.
3. **Test IP header spoofing** — add `X-Forwarded-For: 127.0.0.1`, `X-Real-IP: 127.0.0.1`, `True-Client-IP: 127.0.0.1` to restricted paths. Escalate through RFC 1918 ranges if loopback blocked.
4. **Test path normalization bypasses** — apply Decision Tree by proxy vendor: Nginx alias traversal, Apache %3F truncation, Tomcat semicolon normalization, backend trim char ACL bypass. Use `bypass-url-parser` for automated URL normalization testing.
5. **Test ESI injection** — inject `<!--esi-->TEST<!--esx-->` into reflected params. Confirm with cookie theft `<!--esi $(HTTP_COOKIE) -->` if ESI detected.
6. **Test proxy misrouting** — use OmniOAST Caido plugin to inject OOB callback subdomains in `Host`, `X-Forwarded-For`, `Referer`, `X-Wap-Profile` headers. Observe OOB callbacks for routing-based SSRF.
7. **Check Cloudflare/CDN shared trust** — origin IP discoverable → attempt cross-tenant WAF bypass via attacker-controlled Cloudflare domain with protections disabled.
8. **Demonstrate impact** — for each confirmed bypass, access highest-value resource reachable (API schema, admin panel, internal service, user credentials). Document exact request + response.

> **Adapt to context.** Methodology = preferred starting framework, not rigid checklist. Use target-specific knowledge (architecture, framework, observed behaviour, prior findings) to re-prioritise, skip steps, modify techniques. If documented techniques yield nothing, step back and reason: target's tech stack, unusual behaviours observed, untested attack variations for this vuln class. Generate and test those hypotheses before concluding.

## Technique Reference Index

### Core Technique Guides

| Reference | Covers |
|-----------|--------|
| [reverse-proxy-misconfiguration-overview.md](references/reverse-proxy-misconfiguration-overview.md) | Nginx alias/root flaws, X-Forwarded-For spoofing, Caddy template injection, detection tools |
| [nginx-trim-inconsistency-acl-bypass.md](references/nginx-trim-inconsistency-acl-bypass.md) | Nginx exact-match ACL bypass via backend trim chars; Flask/Spring SSRF via `@`/`;@`; AWS WAF line folding |
| [apache-confusion-attacks.md](references/apache-confusion-attacks.md) | Apache %3F truncation, DocumentRoot escape, handler confusion → RCE (9 CVEs, Apache < 2.4.60) |
| [esi-injection-ssrf-xss-cookie-theft.md](references/esi-injection-ssrf-xss-cookie-theft.md) | ESI injection: SSRF, HttpOnly bypass, XSS, CRLF, DoS — Squid/Varnish/Akamai/Fastly variants |
| [reverse-proxy-misrouting-host-header-ssrf.md](references/reverse-proxy-misrouting-host-header-ssrf.md) | Host header manipulation, absolute URL in request line, `@` path, port confusion → routing SSRF |
| [url-parser-differential-methodology.md](references/url-parser-differential-methodology.md) | Systematic CDN↔WAF↔proxy↔app parser disagreement testing: path normalization, double encoding, semicolons, null bytes, Unicode, backslash, case sensitivity, trailing characters; common vulnerable stacks |

### Access Control Bypass

| Reference | Covers |
|-----------|--------|
| [x-forwarded-for-ip-acl-bypass.md](references/x-forwarded-for-ip-acl-bypass.md) | X-Forwarded-For / X-Real-IP spoofing bypasses IP allowlists on internal endpoints |
| [apache-mod-proxy-hop-by-hop-forwarded-header-stripping-cve-2022-31813.md](references/apache-mod-proxy-hop-by-hop-forwarded-header-stripping-cve-2022-31813.md) | Apache mod_proxy CVE-2022-31813: hop-by-hop header strips X-Forwarded-For, makes backend see no forwarding headers |
| [waf-bypass-url-encoding-semicolon-path-deserialization.md](references/waf-bypass-url-encoding-semicolon-path-deserialization.md) | WAF bypass via URL encoding differential + Tomcat semicolon path normalization + Java deserialization RCE |

### CDN and Cloud Trust Model Exploits

| Reference | Covers |
|-----------|--------|
| [cloudflare-cross-tenant-waf-bypass.md](references/cloudflare-cross-tenant-waf-bypass.md) | Cross-tenant WAF bypass via shared Cloudflare Origin Pull cert or shared IP ranges |
| [cloud-psl-cookie-tossing-session-fixation.md](references/cloud-psl-cookie-tossing-session-fixation.md) | Cookie tossing on cloud parent domains missing from PSL → session fixation ATO |
| [http3-connection-contamination-first-request-routing.md](references/http3-connection-contamination-first-request-routing.md) | HTTP/3 connection coalescing + first-request routing → cross-subdomain contamination |
| [load-balancer-missing-cookie-user-data-leak.md](references/load-balancer-missing-cookie-user-data-leak.md) | Load balancer missing-cookie misrouting leaks other users' data from inline JS |

### Standards & Specifications

| Reference | Covers |
|-----------|--------|
| [rfc8941-structured-fields.md](references/rfc8941-structured-fields.md) | Structured Field Values for HTTP — header parsing rules, data types |
| [rfc9110-http-semantics.md](references/rfc9110-http-semantics.md) | HTTP Semantics — proxy behavior, forwarding, Via header, message transformations |
| [rfc9111-http-caching.md](references/rfc9111-http-caching.md) | HTTP Caching — Cache-Control, freshness, revalidation, shared vs private caches |
| [rfc9112-http11.md](references/rfc9112-http11.md) | HTTP/1.1 — message framing, connection management, chunked encoding |
| [rfc9113-http2.md](references/rfc9113-http2.md) | HTTP/2 — frame types, connection coalescing, stream multiplexing |
