---
name: application-bending
description: "Discover hidden functionality + authz flaws via HTTP tampering through Caido match-and-replace. Boolean flipping, status code manipulation, security header removal. SPAs + API apps. Hidden admin features, client-side authz bypass, feature flags."
tags: [worker]
---

# Application Bending

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

Application bending = discovery methodology, not vuln class. Uses proxy match & replace rules to systematically alter HTTP responses and requests, revealing hidden app features, client-side authz flaws, undocumented API endpoints. Treats every boolean field, status code, and role identifier as potential gate that can be flipped to expose new attack surface. Real vuln is not client-side change but what exposed functionality reveals: new endpoints, admin features, premium functionality lacking server-side authz.

## Reconnaissance & Detection

- Identify app framework (React, Angular, Vue, Next.js) — SPAs with client-side rendering = primary targets because they make UI decisions based on API response data
- Capture baseline API responses; identify fields controlling rendering: boolean flags (`isAdmin`, `isPremium`, `canEdit`, `featureEnabled`), role strings (`role`, `tier`, `plan`), permission arrays, feature flag objects
- Look for JSON config endpoints: `/api/config`, `/api/features`, `/api/settings`, `/api/user/permissions` — often contain most impactful fields to tamper with
- Identify status codes used for access control: 403 (forbidden), 401 (unauthorized), 402 (payment required) — may hide response bodies containing useful data
- Check for client-side routing guards: React Router `PrivateRoute`, Angular route guards, Vue navigation guards — may check local state derived from tampered responses
- Monitor Caido HTTP history for responses containing `"false"`, `"enabled"`, `"admin"`, `"premium"`, `"feature"` — tampering candidates

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|------------------------|-----------|-----------|
| API response contains `"isAdmin": false` or `"role": "user"` | Boolean/role flip via match & replace — observe new UI elements | [caido-match-replace-patterns.md](references/caido-match-replace-patterns.md) |
| 403/401 response with JSON body | Status code change (403→200) — reveal hidden response body | [caido-match-replace-patterns.md](references/caido-match-replace-patterns.md) |
| Response contains `X-Frame-Options` or restrictive CSP | Security header removal — enable framing for clickjacking testing | [caido-match-replace-patterns.md](references/caido-match-replace-patterns.md) |
| 302 redirect hiding response body | Redirect interception — change 302 to 200 to inspect response | [caido-match-replace-patterns.md](references/caido-match-replace-patterns.md) |
| JSON config response with feature flags | Feature flag flipping — enable unreleased or beta features | [hidden-functionality-discovery.md](references/hidden-functionality-discovery.md) |
| New UI elements appear after boolean flip | Document new endpoints and test server-side authorization | [hidden-functionality-discovery.md](references/hidden-functionality-discovery.md) |
| API pagination with small `limit` or `pageSize` | Increase pagination limits via response tampering | [response-tampering-techniques.md](references/response-tampering-techniques.md) |
| Error response with validation message | Change error to success to discover downstream behavior | [response-tampering-techniques.md](references/response-tampering-techniques.md) |
| WebSocket messages with role/permission data | WebSocket message tampering for real-time UI manipulation | [response-tampering-techniques.md](references/response-tampering-techniques.md) |

## Methodology

1. **Capture baseline** — Browse app normally, capture all API responses in Caido. Identify JSON fields containing booleans, roles, permissions, feature flags, tier info. Document baseline UI state.
2. **Create match & replace rules** — In Caido, create response body match & replace rules targeting identified fields. Start broad (all `false` to `true`), narrow to specific fields if broad rule breaks functionality.
3. **Browse with rules active** — Navigate every section with rules active. Compare UI to baseline — note every new menu item, button, page, and API call appearing.
4. **Document new attack surface** — For each newly visible feature, capture API endpoints called, params sent, data displayed. These = real findings — undocumented endpoints to test for server-side authz.
5. **Disable rules and test server-side** — Turn off match & replace rules, directly call each discovered endpoint. If server returns data or performs actions without proper authz, this = broken access control vuln.
6. **Test status code gates** — Create rules to change 403/401/402 responses to 200. Check if forbidden endpoints return useful data in response body normally hidden by status code.
7. **Test security header removal** — Remove `X-Frame-Options`, `Content-Security-Policy`, `X-Content-Type-Options` via header match & replace rules to assess impact of their absence.
8. **Iterate per role** — Repeat entire process for each user role (free user, paid user, admin, support agent) to identify role-specific hidden features.

## Technique Reference Index

### Match & Replace Patterns

| Reference | Covers |
|-----------|--------|
| [caido-match-replace-patterns.md](references/caido-match-replace-patterns.md) | Caido rule config for response body, status code, header tampering; boolean flip, role change, security header removal, redirect interception; bulk patterns and domain scoping |

### Feature Discovery

| Reference | Covers |
|-----------|--------|
| [hidden-functionality-discovery.md](references/hidden-functionality-discovery.md) | Systematic methodology for discovering hidden features via response tampering; feature flag identification, role-gated UI components, A/B test flags, beta feature toggles; documenting discovered endpoints |
| [caido-match-replace-false-to-true-feature-discovery.md](references/caido-match-replace-false-to-true-feature-discovery.md) | FALSE2TRUE response flipping (`false`→`true`, `READONLY`→`ADMIN`) to unlock hidden UI, unreleased features, and admin-only functionality; client-side flip → server-side authz testing of exposed endpoints; privilege-escalation angle |

### Advanced Tampering

| Reference | Covers |
|-----------|--------|
| [response-tampering-techniques.md](references/response-tampering-techniques.md) | Pagination limit manipulation, error-to-success conversion, client-side validation removal, WebSocket message tampering, redirect chain analysis, debug header injection; decision tree by app type |
