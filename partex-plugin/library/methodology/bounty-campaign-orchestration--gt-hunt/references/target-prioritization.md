# Target Prioritization

Scoring model for ranking EV-clusters within a bug bounty campaign. Four dimensions → composite score that feeds the director's cluster ranking (`state/intel-ranking.json`); the top-ranked cluster is locked and driven end-to-end (Phase 0–7).

---

## Scoring Dimensions

### 1. Technology Risk Score (0-10)

Likelihood target's tech stack contains exploitable vulns.

| Technology | Score | Rationale |
|---|---|---|
| Custom PHP application | 9 | High vulnerability density, often lacks framework protections |
| Legacy ASP.NET WebForms | 8 | ViewState issues, older patterns |
| Ruby on Rails (< 6.0) | 7 | Mass assignment history, older versions have CVEs |
| Express.js / Node.js custom | 7 | Prototype pollution, callback-based auth mistakes, NoSQL injection |
| Django / Flask | 5 | Good defaults, but custom code → IDOR and logic bugs |
| Java Spring Boot | 5 | Strong framework security, complex deserialization surface |
| React / Vue / Angular SPA with API | 6 | DOM XSS in frontend, API often less hardened |
| WordPress with custom plugins | 8 | Core hardened, plugins = vulnerability goldmines |
| Static site (Hugo, Jekyll) | 1 | Minimal attack surface unless backed by API |
| Shopify / Squarespace hosted | 1 | Platform-managed security |
| GraphQL API | 7 | Introspection, batching, nested query abuse, authz gaps |
| gRPC API | 5 | Less tested, strong typing reduces injection surface |

### 2. Functionality Risk Score (0-10, cap at 10)

| Feature | Score | Reason |
|---|---|---|
| Authentication (login, registration) | +2 | Brute force, enumeration, session management |
| OAuth / SSO integration | +3 | Token theft, redirect URI manipulation |
| Payment processing | +3 | Transaction manipulation, race conditions |
| File upload | +3 | RCE via upload bypass, path traversal, SSRF |
| File download / export | +2 | Path traversal, SSRF, injection in export formats |
| Admin panel | +3 | Privilege escalation, IDOR on admin functions |
| User profile with rich content | +2 | Stored XSS, IDOR, mass assignment |
| Search functionality | +2 | SQLi, XSS, LDAP injection, Elasticsearch query injection |
| Webhook / callback configuration | +2 | SSRF, blind SSRF, data exfiltration |
| API with documentation | +2 | Well-defined surface for systematic testing |
| GraphQL introspection enabled | +2 | Full schema disclosure enables targeted exploitation |
| Real-time features (WebSocket, SSE) | +1 | CSWSH, injection via WebSocket messages |

### 3. Exposure Score (0-10)

| Exposure Level | Score |
|---|---|
| Fully public, no auth required | 10 |
| Public with optional auth | 8 |
| Free registration available | 7 |
| Invite-only registration | 4 |
| Paid subscription required | 3 |
| Internal / VPN only | 1 |
| Mobile app only (no web) | 5 |

### 4. Bounty Alignment Score (0-10)

1. ID top-3 payout vuln classes from bounty table + disclosed reports
2. Assess likelihood target contains those classes
3. Score alignment

| Alignment | Score |
|---|---|
| Target prime candidate for program's highest-paying vuln class | 10 |
| Target has features matching 2 of top-3 payout classes | 7 |
| Target's likely vulns are medium-payout classes | 5 |
| Target's likely vulns are low-payout classes | 3 |
| Target unlikely to have any high-payout vulns | 1 |

---

## Composite Score

```
Composite = (Technology × 0.25) + (Functionality × 0.30) + (Exposure × 0.20) + (Bounty Alignment × 0.25)
```

| Score | Priority | EV-Cluster Rank |
|---|---|---|
| 7.0 - 10.0 | Critical | Lock first; drive end-to-end (Phase 0–7) |
| 5.0 - 6.9 | High | Next in `state/intel-ranking.json`; lock after Critical exhausts |
| 3.0 - 4.9 | Medium | Lower in the ranking; lock if higher clusters exhaust |
| 1.0 - 2.9 | Low | Bottom of ranking; test only if time permits |

---

## Worked Examples

**Express.js API with admin panel:** Tech 7 + Functionality 10 + Exposure 7 + Bounty 9 = (1.75 + 3.00 + 1.40 + 2.25) = **8.40 — Critical**

**Marketing WordPress site:** Tech 4 + Functionality 3 + Exposure 10 + Bounty 2 = (1.00 + 0.90 + 2.00 + 0.50) = **4.40 — Medium**

**React SPA with GraphQL:** Tech 7 + Functionality 9 + Exposure 7 + Bounty 8 = (1.75 + 2.70 + 1.40 + 2.00) = **7.85 — Critical**

---

## Deprioritization Signals

Apply after calculating base composite. Don't reduce below 1.0.

| Signal | Adjustment |
|---|---|
| Heavy WAF with aggressive blocking | -2 |
| Strict rate limiting (< 5 req/sec) | -1 |
| Recently tested by community (many disclosures last 30 days) | -2 |
| Program response time > 14 days | -1 |
| CAPTCHA on all forms | -1 |
