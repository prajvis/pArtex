# OpenHunt Custom Workflows

Passive detection net for the OpenHunt security testing pipeline.
All workflows write signals with `reporter: "openhunt-detect"` — not confirmed findings.

Reference: `caido/community-workflows/` for community-maintained workflows.

## Workflows (97 total)

| ID | Name | Category | Colour | Dedup | Community Overlap |
|----|------|----------|--------|-------|-------------------|
| hunt-admin-interface-detector | Admin Interface Detector | Access Control | ⬤ `#f97316` | per-host-path | gap-sus-params (complements — this focuses on admin paths and privilege fields rather than generic suspicious parameters) |
| hunt-business-logic-surface | Business Logic Surface | Access Control | ⬤ `#f59e0b` | per-host-method-path | none |
| hunt-idor-surface-mapper | IDOR Surface Mapper | Access Control | ⬤ `#3b82f6` | per-host-pattern | gap-sus-params (complements — this maps resource identifier patterns and normalizes paths for IDOR-specific dedup rather than flagging generic suspicious parameters) |
| hunt-mass-assignment-indicator | Mass Assignment Indicator | Access Control | ⬤ `#f59e0b` | per-host-method-path | gap-sus-params (complements — this specifically targets privilege-escalation fields in write request bodies and identifies unmapped response fields as injection candidates) |
| hunt-race-condition-surface | Race Condition Surface Mapper | Access Control | ⬤ `#f59e0b` | per-host-method-path | none |
| hunt-rate-limit-absence | Rate Limiting Absence Detector | Access Control | ⬤ `#f59e0b` | per-host-path | none |
| hunt-account-registration-surface | Account Registration Surface Detector | Authentication | ⬤ `#a855f7` | per-host | none |
| hunt-account-takeover-surface | Account Takeover Surface | Authentication | ⬤ `#a855f7` | per-host-path | none |
| hunt-cryptographic-exploitation-surface | Cryptographic Exploitation Surface | Authentication | ⬤ `#a855f7` | per-host-path | none |
| hunt-jwt-weakness-analyzer | JWT Weakness Analyzer | Authentication | ⬤ `#a855f7` | per-host-path-slug | none (no community workflows analyze JWT structure) |
| hunt-mfa-otp-surface-mapper | MFA / OTP Surface Mapper | Authentication | ⬤ `#a855f7` | per-host-path | none |
| hunt-oauth-oidc-surface-mapper | OAuth / OIDC Surface Mapper | Authentication | ⬤ `#a855f7` | per-host-path | none |
| hunt-saml-response-analyzer | SAML Response Analyzer | Authentication | ⬤ `#a855f7` | per-host-path | none |
| hunt-type-juggling-surface | Type Juggling Surface | Authentication | ⬤ `#a855f7` | per-host-path | none |
| hunt-auth-token-in-url | Auth Token in URL Detector | Authentication / Information Disclosure | ⬤ `#ef4444` | per-host-path-paramName | none |
| hunt-session-cookie-analyzer | Session Cookie Analyzer | Authentication / Session Management | ⬤ `#a855f7` | per-host-cookieName | SameSiteFinder (catalogs SameSite values), Cookie Reflection (detects cookie value in body) |
| hunt-cache-poisoning-surface | Cache Poisoning Surface | Caching & Proxies | ⬤ `#f59e0b` | per-host-path | hostname-in-response (complements — this detects cache-specific indicators beyond simple host reflection) |
| hunt-reverse-proxy-misconfig | Reverse Proxy Misconfiguration | Caching & Proxies | ⬤ `#f59e0b` | per-host-path | none (proxy-chain fingerprinting deferred to hunt-request-smuggling-indicators) |
| hunt-web-cache-deception-surface | Web Cache Deception Surface | Caching & Proxies | ⬤ `#f59e0b` | per-host-path | none |
| hunt-cloud-resource-exposure | Cloud Resource Exposure | Cloud & Infrastructure | ⬤ `#f97316` | per-host-path | none |
| hunt-jolokia-jvmti-detector | Jolokia / JVMTI MBean Detector | Cloud & Infrastructure | ⬤ `#dc2626` | per-host-path-slug | none |
| hunt-google-api-attack-surface | Google API Attack Surface Mapper | Cloud & Infrastructure | ⬤ `#3b82f6` | per-host-path-slug | hunt-api-key-detector (complements — that workflow surfaces leaked API keys generally; this maps the Google auth-primitive landscape per host) |
| hunt-google-discovery-surface | Google Discovery Document Surface | Cloud & Infrastructure | ⬤ `#3b82f6` | per-host-path-slug | none |
| hunt-graphql-attack-surface | GraphQL Attack Surface | Cloud & Infrastructure | ⬤ `#3b82f6` | per-host-path | introspection-query (complements — this covers attack surface beyond introspection) |
| hunt-subdomain-takeover | Subdomain Takeover Indicators | Cloud & Infrastructure | ⬤ `#ef4444` | per-host | none |
| hunt-websocket-attack-surface | WebSocket Attack Surface | Cloud & Infrastructure | ⬤ `#3b82f6` | per-host-path | none |
| hunt-client-side-path-traversal | Client-Side Path Traversal | File Handling | ⬤ `#ef4444` | per-host-path | none |
| hunt-file-upload-detector | File Upload Endpoint Detector | File Handling | ⬤ `#3b82f6` | per-host-path | none |
| hunt-lfi-response-patterns | LFI / File Inclusion Response Patterns | File Handling | ⬤ `#ef4444` | per-host-path | none |
| hunt-path-traversal-indicators | Path Traversal Indicators | File Handling | ⬤ `#ef4444` | per-host-path | none |
| hunt-zip-slip-surface | Zip Slip Surface | File Handling | ⬤ `#f59e0b` | per-host-path | none |
| hunt-content-type-sniffing | Content-Type Sniffing | Headers & Security Configuration | ⬤ `#f59e0b` | per-host-path-slug | none |
| hunt-cookie-scope-creep | Cookie Scope Creep Detector | Headers & Security Configuration | ⬤ `#a855f7` | per-host-path | none |
| hunt-hsts-bypass-detector | HSTS Bypass Detector | Headers & Security Configuration | ⬤ `#6b7280` | per-host | none |
| hunt-security-headers | Security Headers Analyzer | Headers & Security Configuration | ⬤ `#6b7280` | per-host | none |
| hunt-api-key-detector | API Key Pattern Detector | Information Disclosure | ⬤ `#ef4444` | per-host-path | secret-sniffer, leakz |
| hunt-api-versioning-surface | API Versioning Surface | Information Disclosure | ⬤ `#3b82f6` | per-host-path-slug | none |
| hunt-cert-transparency-leak | Certificate Transparency Leak | Information Disclosure | ⬤ `#3b82f6` | per-host-path-slug | none |
| hunt-google-protojson-error-oracle | Google ProtoJSON Error Oracle Leak | Information Disclosure | ⬤ `#f97316` | per-host-path | none |
| hunt-error-debug-leak | Error/Debug Leak Analyzer | Information Disclosure | ⬤ `#f97316` | per-host-path | none |
| hunt-internal-leak-detector | Internal Leak Detector | Information Disclosure | ⬤ `#f97316` | per-host-path | none |
| hunt-password-credential-response | Password / Credential in Response | Information Disclosure | ⬤ `#ef4444` | per-host-path | none |
| hunt-scm-disclosure | SCM, Config & Archive Disclosure | Information Disclosure | ⬤ `#ef4444` | per-host-path | none |
| hunt-sensitive-data-sniffer | Sensitive Data Sniffer | Information Disclosure | ⬤ `#ef4444` | per-host-path | leakz |
| hunt-stack-trace-detector | Stack Trace Detector | Information Disclosure | ⬤ `#ef4444` | per-host-path | none |
| hunt-tech-fingerprint | Technology Fingerprinting | Information Disclosure | ⬤ `#22c55e` | per-host | none |
| hunt-http2-connection-surface | HTTP/2 Connection Surface | Infrastructure (Derived) | ⬤ `#3b82f6` | per-host | none |
| hunt-crlf-injection-surface | CRLF Injection Surface | Injection | ⬤ `#f97316` | per-host-path | none |
| hunt-command-injection-indicators | Command Injection Indicators | Injection | ⬤ `#ef4444` | per-host-path | OWASP Top 25 community workflow flags some cmd-parameter names by name only; |
| hunt-deserialization-surface | Deserialization Surface Mapper | Injection | ⬤ `#ef4444` | per-host-path | detect-viewstate (covers __VIEWSTATE presence; we extend with full deserialization format detection) |
| hunt-email-injection-surface | Email Injection Surface | Injection | ⬤ `#f97316` | per-host-path | none |
| hunt-graphql-batching-abuse | GraphQL Batching Abuse | Injection | ⬤ `#f59e0b` | per-host-path-slug | none |
| hunt-graphql-introspection-detector | GraphQL Introspection Detector | Injection | ⬤ `#3b82f6` | per-host-path | introspection-query (that workflow GENERATES introspection payloads for active testing; |
| hunt-ldap-injection-indicators | LDAP Injection Indicators | Injection | ⬤ `#f97316` | per-host-path | none |
| hunt-nosql-injection-surface | NoSQL Injection Surface | Injection | ⬤ `#f59e0b` | per-host-path | none |
| hunt-sql-error-detector | SQL Error Detector | Injection | ⬤ `#ef4444` | per-host-path | owasptop25 (parameter names only, not error detection) |
| hunt-ssi-esi-indicators | SSI / ESI Indicators | Injection | ⬤ `#f97316` | per-host-path | none |
| hunt-ssti-indicator | SSTI Indicator | Injection | ⬤ `#ef4444` | per-host-path | none |
| hunt-xxe-xml-processing-surface | XXE / XML Processing Surface | Injection | ⬤ `#f59e0b` | per-host-path | detect-viewstate covers __VIEWSTATE; we complement with broader XML/SOAP/SVG |
| hunt-csv-formula-injection | CSV / Formula Injection Surface | Injection (Derived) | ⬤ `#f59e0b` | per-host-path | none |
| hunt-latex-injection-surface | LaTeX Injection Surface | Injection (Derived) | ⬤ `#f59e0b` | per-host-path | none |
| hunt-lucene-solr-injection | Lucene / Solr Injection Surface | Injection (Derived) | ⬤ `#f59e0b` | per-host-path | gap-sus-params (flags q/query/search param names under SQLI — no Solr-specific error or response pattern detection) |
| hunt-xpath-injection-indicators | XPath Injection Indicators | Injection (Derived) | ⬤ `#f97316` | per-host-path | none |
| hunt-xslt-processing-surface | XSLT Processing Surface | Injection (Derived) | ⬤ `#f97316` | per-host-path | none |
| hunt-debug-mode-indicator | Debug / Development Mode Indicator | Miscellaneous High-Value | ⬤ `#ef4444` | per-host-path | none |
| hunt-insecure-randomness | Insecure Randomness Indicator | Miscellaneous High-Value | ⬤ `#f97316` | per-host-path | none |
| hunt-response-code-patterns | Interesting Response Code Patterns | Miscellaneous High-Value | ⬤ `#f59e0b` | per-host-path | none |
| hunt-webhook-integration | Third-Party / Webhook Integration Surface | Miscellaneous High-Value | ⬤ `#3b82f6` | per-host-path | none |
| hunt-timing-attack-surface | Timing Attack Surface | Miscellaneous High-Value | ⬤ `#f59e0b` | per-host-path | none |
| hunt-hidden-parameter-surface | Hidden Parameter Surface | Request Manipulation | ⬤ `#f59e0b` | per-host-path | none |
| hunt-sspp-surface | Server-Side Parameter Pollution Surface | Request Manipulation (Derived) | ⬤ `#f59e0b` | per-host-path | hpp-surface (HPP detects duplicate param names in single request; SSPP is server-to-internal-API forwarding — distinct attack class) |
| hunt-verb-tampering-surface | Verb Tampering Surface | Request Manipulation (Derived) | ⬤ `#f59e0b` | per-host-path | none |
| hunt-cors-misconfiguration | CORS Misconfiguration Detector | SSRF & Request Manipulation | ⬤ `#f97316` | per-host | none (standalone CORS misconfiguration detector) |
| hunt-cors-preflight-absence | CORS Preflight Absence | SSRF & Request Manipulation | ⬤ `#f97316` | per-host-path-slug | none |
| hunt-http-method-discovery | HTTP Method Discovery | SSRF & Request Manipulation | ⬤ `#3b82f6` | per-host-path-slug | none |
| hunt-csrf-surface-mapper | CSRF Surface Mapper | SSRF & Request Manipulation | ⬤ `#f59e0b` | per-host + method + path | none |
| hunt-hpp-surface | HTTP Parameter Pollution Surface | SSRF & Request Manipulation | ⬤ `#6b7280` | per-host-path | gap-sus-params (no overlap — gap-sus-params identifies suspicious param names; this identifies structural duplication) |
| hunt-host-header-poisoning | Host Header Poisoning Reflection | SSRF & Request Manipulation | ⬤ `#f97316` | per-host-path | hostname-in-response (complements — community workflow detects any host reflection; this detects reflection specifically in exploitable HTML contexts) |
| hunt-open-redirect-collector | Open Redirect Collector | SSRF & Request Manipulation | ⬤ `#f59e0b` | per-host-path | none |
| hunt-request-smuggling-indicators | Request Smuggling Indicators | SSRF & Request Manipulation | ⬤ `#f97316` | per-host | content-length-mismatch (complements — community checks CL vs actual body size; this checks for smuggling infrastructure indicators), multiple-server-headers (complements — community detects multiple Server values; this uses that as one of many multi-hop proxy signals) |
| hunt-ssrf-parameter-mapper | SSRF Parameter Mapper | SSRF & Request Manipulation | ⬤ `#f59e0b` | per-host + param name | gap-sus-params (complements — gap-sus-params flags known SSRF param names; this detects when parameter VALUES look like URLs regardless of param name) |
| hunt-dns-rebinding-surface | DNS Rebinding Surface | Server-Side Request | ⬤ `#3b82f6` | per-host-path | none |
| hunt-headless-browser-surface | Headless Browser Surface | Server-Side Request | ⬤ `#3b82f6` | per-host-path | none |
| hunt-auto-auth-renewal | Auto Auth Renewal | Session Management | ⬤ `#22c55e` | per-host | none (no community workflows handle automatic auth renewal) |
| hunt-csp-analyzer | CSP Analyzer | XSS & Client-Side | ⬤ `#f59e0b` | per-host | none |
| hunt-css-injection-surface | CSS Injection Surface | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | none |
| hunt-clickjacking-surface | Clickjacking Surface Detector | XSS & Client-Side | ⬤ `#6b7280` | per-host-path | none |
| hunt-client-cve-surface | Client-Side CVE Surface | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | none |
| hunt-cross-site-leak-surface | Cross-Site Leak Surface | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | none |
| hunt-dom-clobbering-surface | DOM Clobbering Surface | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | none |
| hunt-dom-sink-collector | DOM Sink Collector | XSS & Client-Side | ⬤ `#f97316` | per-host-path | owasptop25 (complements by analyzing JS response bodies for DOM XSS patterns rather than parameter names) |
| hunt-electron-exploitation-surface | Electron Exploitation Surface | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | none |
| hunt-prototype-pollution | Prototype Pollution Gadget Scanner | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | none |
| hunt-reflected-params | Reflected Parameter Detector | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | owasptop25 (complements by detecting actual parameter value reflection rather than just parameter name presence) |
| hunt-spa-state-manipulation | SPA State Manipulation | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | none |
| hunt-tabnabbing-surface | Tabnabbing Surface | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | none |
| hunt-postmessage-handler | postMessage Handler Scanner | XSS & Client-Side | ⬤ `#f59e0b` | per-host-path | none |
