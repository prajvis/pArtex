# Cookie Purpose Classification

Cookie name → vendor + purpose lookup. Separates analytics/marketing trackers (low-value target, often OOS) from session/auth/CSRF cookies (primary target). Also infers third-party tech stack from cookie fingerprint.

## Lookup Source

- **Primary**: `https://cookie.is/` — searchable cookie database. Maps cookie name → vendor → category (Strictly Necessary / Functional / Performance/Analytics / Marketing/Advertising) → description.
- **Alternate**: `https://cookiedatabase.org/` — community-maintained, JSON export available.
- **Alternate**: `https://cookiepedia.co.uk/` — OneTrust-backed catalog, broader coverage of enterprise vendors.

Use cookie.is first; fall back to others when name is uncommon (custom session prefixes, internal cookies).

## Lookup Workflow

1. Enumerate cookies from Caido HTTP history (`Set-Cookie` headers) and browser DevTools Application tab. Record name, domain, path, attributes.
2. For each cookie name: search `cookie.is` (`https://cookie.is/?q=<name>`). Note vendor + category.
3. Tag each cookie with one of: `session` / `auth` / `csrf` / `functional` / `analytics` / `marketing` / `unknown`.
4. Cookies that resolve to known third-party vendor (Google, Meta, Cloudflare, Hotjar, Intercom, Segment, Mixpanel, etc.) → tech-stack inference. Cross-reference with Wappalyzer / response headers / JS bundle hostnames.
5. Cookies with `unknown` tag from `cookie.is` = first-party custom cookies. Higher attack priority — likely session/auth/feature flags.

## Common Cookie Fingerprints

| Cookie name pattern | Vendor / tech | Category |
|---|---|---|
| `_ga`, `_ga_*`, `_gid`, `_gat` | Google Analytics 4 / Universal Analytics | analytics |
| `_gcl_au`, `_gcl_aw` | Google Ads conversion linker | marketing |
| `__cf_bm`, `cf_clearance`, `__cflb` | Cloudflare bot management / load balancer | functional |
| `_hjSession*`, `_hjid`, `_hjIncludedInSessionSample` | Hotjar session recording | analytics |
| `intercom-id-*`, `intercom-session-*` | Intercom chat widget | functional |
| `_fbp`, `fr`, `_fbc` | Meta/Facebook Pixel | marketing |
| `ajs_anonymous_id`, `ajs_user_id` | Segment analytics | analytics |
| `mp_*_mixpanel` | Mixpanel | analytics |
| `optimizelyEndUserId` | Optimizely A/B testing | functional |
| `_dd_s`, `dd_cookie_test_*` | Datadog RUM | analytics |
| `XSRF-TOKEN`, `csrftoken`, `csrf_token` | Django / Laravel / Angular CSRF | csrf |
| `JSESSIONID` | Java servlet container (Tomcat, Jetty, JBoss) | session |
| `PHPSESSID` | PHP default session | session |
| `ASP.NET_SessionId`, `.ASPXAUTH` | ASP.NET session + forms auth | session/auth |
| `connect.sid` | Node.js `express-session` | session |
| `laravel_session`, `XSRF-TOKEN` | Laravel | session/csrf |
| `_session_id`, `_<app>_session` | Rails default session | session |
| `sails.sid` | Sails.js | session |
| `next-auth.session-token`, `__Secure-next-auth.*` | NextAuth.js | auth |
| `auth0.*`, `appSession` | Auth0 | auth |
| `okta-oauth-state`, `okta-oauth-nonce` | Okta OAuth | auth |
| `__Host-*`, `__Secure-*` prefix | Browser-enforced scoping (any vendor) | session/auth (high integrity) |

## Triage Impact

Attacks against analytics/marketing cookies = generally N/A on bug bounty programs:

- Tracker cookie owned by third party (Google, Meta, Hotjar) — target lacks remediation authority.
- Missing `HttpOnly` / `Secure` / `SameSite` on `_ga` / `_fbp` / `_hjid` = configuration recommendation, not vuln.
- Cookie tossing analytics cookie = no impact (no auth/CSRF dependency).

Attacks against session/auth/CSRF cookies = full priority:

- Tossing, jar overflow, SameSite bypass, path manipulation all in scope.
- `__Host-` prefix absence on session cookie = legitimate finding when paired w/ controllable subdomain (see [cookie-tossing-subdomain.md](cookie-tossing-subdomain.md)).

Functional cookies (Cloudflare `cf_clearance`, Optimizely, Intercom session) = case-by-case. Cloudflare cookies tied to WAF bypass surface. Optimizely cookies may control feature flags / experiment buckets — abuse-of-functionality candidate.

## Tech-Stack Inference

Cookie fingerprint accelerates tech mapping during recon:

- `connect.sid` + no other framework cookies → Node.js/Express
- `JSESSIONID` + `Set-Cookie: Path=/<appname>` → Java app w/ deployed WAR context
- `_session_id` + `XSRF-TOKEN` w/ Rails-style names → Ruby on Rails
- `PHPSESSID` + `laravel_session` → Laravel on PHP (Symfony if `MOCKSESSID` / `sf_redirect`)
- `ASP.NET_SessionId` + `.ASPXAUTH` → ASP.NET Forms auth
- `next-auth.*` + `__Host-next-auth.csrf-token` → Next.js w/ NextAuth.js
- `incap_ses_*`, `visid_incap_*` → Imperva Incapsula WAF/CDN
- `AWSALB`, `AWSALBCORS` → AWS Application Load Balancer
- `ARRAffinity` → Azure App Service
- `GCLB` → Google Cloud Load Balancer

Feeds into specialist agent dispatch (e.g. `nextjs-security`, `fastapi-security`, `supabase-security`) and WAF-bypass technique selection.

## When to Skip Lookup

- Cookie name is generic + value pattern matches known framework (e.g. `sessionid` from Django, value = 32-char hex) — framework inference is enough.
- Cookie has `__Host-` / `__Secure-` prefix — already known to be high-integrity auth state; classify as `auth` without lookup.
- Bulk scope filtering on a hunt with 100+ cookies — script the lookup against `cookiedatabase.org` JSON export rather than manual queries.

## Anti-Patterns

- Reporting "missing HttpOnly on `_ga`" — analytics tracker, no session impact, N/A.
- Reporting "missing Secure on `__cf_bm`" — Cloudflare-controlled, target cannot remediate, N/A.
- Cookie tossing PoC against `_fbp` — no auth/CSRF dependency, no impact.
- Treating unknown-vendor first-party cookie as analytics without lookup — risks deprioritizing real session cookies. Always verify via `cookie.is` or framework match before downgrading.

## Cross-References

- [cookie-tossing-subdomain.md](cookie-tossing-subdomain.md) — `__Host-` prefix mitigation for session cookies identified here as `session` / `auth`.
- [cookie-jar-overflow.md](cookie-jar-overflow.md) — eviction targeting must focus on session/CSRF cookies, not analytics noise.
- `${CLAUDE_PLUGIN_ROOT}/skills/bug-triage-methodology/SKILL.md` — Common False Positives table now includes analytics-cookie attribute findings.
- `${CLAUDE_PLUGIN_ROOT}/skills/false-positive-check/SKILL.md` — auto-FP heuristic for tracker-cookie attribute reports.
