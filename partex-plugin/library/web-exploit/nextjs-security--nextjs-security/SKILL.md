---
name: nextjs-security
description: "Test Next.js vulns: middleware auth bypass, API route authz gaps, ISR cache poisoning, RSC data leak, server action tampering. Target: /_next/static/, __NEXT_DATA__, x-nextjs-cache, x-middleware-subrequest."
tags: [worker]
---

# Next.js Security Testing

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**


Next.js has framework-specific attack surface from layered architecture: middleware runs at edge before routing, API routes and server components execute in Node.js, ISR caching sits between origin and CDN. Gaps emerge when middleware-based auth bypassed via path normalization or header injection, when API routes lack auth checks middleware applies to page routes, when ISR cache poisoned with attacker content, when server component data or server action params exposed to client manipulation. Distinct from generic web flaws — needs Next.js-specific methodology.

## Reconnaissance & Detection

- Fingerprint Next.js: `/_next/static/`, `/_next/data/`, `__NEXT_DATA__` script tag, `x-nextjs-cache` header, `x-middleware-rewrite` or `x-middleware-redirect` headers
- Identify router type: `/_next/data/*.json` responses indicate Pages Router with `getServerSideProps`/`getStaticProps`; RSC payload format (streaming text with `0:`, `1:` prefixes) indicates App Router
- Check middleware: `x-middleware-rewrite`, `x-middleware-redirect`, custom headers added by middleware. Absent middleware headers on some paths suggest matcher gaps
- Enum API routes: check `/api/*` paths; often lack middleware coverage even when page routes protected
- Check ISR: `x-nextjs-cache: HIT|MISS|STALE` reveals ISR caching. `Cache-Control: s-maxage=X, stale-while-revalidate` confirms ISR
- Inspect `__NEXT_DATA__` for sensitive props: page props serialized in `<script id="__NEXT_DATA__">` may contain server-only data
- Find server action endpoints: POST requests with `Next-Action` header or `$ACTION_ID` in body indicate server actions
- Check on-demand revalidation: probe `/api/revalidate`, `/api/revalidate-path`, similar endpoints accepting `secret` or `token`
- Test path variations: `/_next/../admin`, `/admin.html`, `/admin/`, `/%5F_next/` to detect normalization differences between middleware and router

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|------------------------|-----------|-----------|
| Middleware adds auth headers or redirects unauth users; Next.js < 14.1.1 | Path normalization bypass: `/_next/../protected-path` skips middleware | [nextjs-middleware-bypass.md](references/nextjs-middleware-bypass.md) |
| Next.js < 15.2.3; middleware enforces auth | x-middleware-subrequest header injection: skip middleware (CVE-2025-29927) | [nextjs-middleware-bypass.md](references/nextjs-middleware-bypass.md) |
| Middleware matcher uses specific path patterns; some paths unmatched | Locale prefix injection or trailing slash manipulation to escape matcher | [nextjs-middleware-bypass.md](references/nextjs-middleware-bypass.md) |
| `x-nextjs-cache` header present; ISR revalidation endpoints exposed | ISR cache poisoning via on-demand revalidation with leaked/guessed secret | [nextjs-isr-cache-poisoning.md](references/nextjs-isr-cache-poisoning.md) |
| ISR pages with `stale-while-revalidate`; attacker can influence data source | Poison ISR cache during revalidation window with attacker data | [nextjs-isr-cache-poisoning.md](references/nextjs-isr-cache-poisoning.md) |
| App Router with RSC; `_rsc` query param accepted | RSC payload inspection: extract server-side data from RSC wire format | [nextjs-rsc-data-leakage.md](references/nextjs-rsc-data-leakage.md) |
| `__next_router_state_tree` header reveals component tree | Enum server components and data dependencies via state tree | [nextjs-rsc-data-leakage.md](references/nextjs-rsc-data-leakage.md) |
| Server actions present (POST with `Next-Action` header) | Param tampering: modify serialized action args to bypass validation | [nextjs-server-actions.md](references/nextjs-server-actions.md) |
| Server action uses closured variables from client component | Bound argument manipulation: modify encrypted bound args in action payload | [nextjs-server-actions.md](references/nextjs-server-actions.md) |
| API routes exist alongside middleware-protected page routes | Test API routes directly: middleware may not cover `/api/*` paths | [nextjs-api-route-auth.md](references/nextjs-api-route-auth.md) |
| `getServerSideProps` fetches with auth; equivalent API route has no auth | Direct API route access bypasses page-level auth | [nextjs-api-route-auth.md](references/nextjs-api-route-auth.md) |

## Methodology

1. **Fingerprint and version** — identify Next.js version from `/_next/static/` chunk filenames, `__NEXT_DATA__` `buildId`, or response headers. Determine App Router or Pages Router. Note middleware presence from response headers.
2. **Test middleware bypass** — if middleware enforces auth, test path normalization variants (`/_next/../path`, `/path/`, `/%2e%2e/path`). On versions < 15.2.3, test `x-middleware-subrequest` header injection. Test locale prefix injection if i18n configured. See [nextjs-middleware-bypass.md](references/nextjs-middleware-bypass.md).
3. **Audit API route coverage** — enum all `/api/*`. Test each with no auth. Compare auth behavior between page routes (pass through middleware) and API routes (may not). Check edge runtime vs Node runtime differences. See [nextjs-api-route-auth.md](references/nextjs-api-route-auth.md).
4. **Inspect ISR caching** — check `x-nextjs-cache` headers. Probe on-demand revalidation endpoints (`/api/revalidate?secret=`). Test if attacker-controlled data cached during ISR revalidation. See [nextjs-isr-cache-poisoning.md](references/nextjs-isr-cache-poisoning.md).
5. **Examine RSC data** — App Router: add `?_rsc=` to page requests, inspect RSC wire format. Check `__NEXT_DATA__` on Pages Router for over-exposed server-side props. Look for sensitive data in component props. See [nextjs-rsc-data-leakage.md](references/nextjs-rsc-data-leakage.md).
6. **Test server actions** — intercept server action POSTs (identified by `Next-Action` header). Modify serialized args. Test if server-side validation bypassed when client checks removed. Test bound argument manipulation. See [nextjs-server-actions.md](references/nextjs-server-actions.md).
7. **Document** — record Next.js version, bypass technique, HTTP requests, impact (auth bypass, data exposure, cache poisoning affecting all users).

> **Adapt to context.** Methodology is a starting framework, not rigid checklist. Use target-specific knowledge — architecture, framework, observed behaviour, prior findings — to re-prioritise, skip steps, or modify techniques. If documented techniques yield nothing, reason about target: stack, observed behaviours, untested variations. Generate and test hypotheses before concluding.

## Technique Reference Index

### Middleware and Routing

| Reference | Covers |
|-----------|--------|
| [nextjs-middleware-bypass.md](references/nextjs-middleware-bypass.md) | Path normalization bypass, x-middleware-subrequest header injection (CVE-2025-29927), locale prefix manipulation, trailing slash normalization, middleware matcher gaps |
| [nextjs-api-route-auth.md](references/nextjs-api-route-auth.md) | API route auth gaps, middleware coverage inconsistency, edge vs Node runtime auth differences, direct API route access bypassing page auth |

### Caching and Data Exposure

| Reference | Covers |
|-----------|--------|
| [nextjs-isr-cache-poisoning.md](references/nextjs-isr-cache-poisoning.md) | ISR revalidation endpoint exposure, cache poisoning during stale-while-revalidate window, on-demand revalidation secret leakage, cache key manipulation |
| [nextjs-rsc-data-leakage.md](references/nextjs-rsc-data-leakage.md) | RSC wire format data extraction, `_rsc` parameter inspection, server component prop leakage, `use server` boundary violations, `__NEXT_DATA__` over-serialization |

### Server Actions

| Reference | Covers |
|-----------|--------|
| [nextjs-server-actions.md](references/nextjs-server-actions.md) | Server action endpoint discovery, parameter tampering, closured variable manipulation, bound argument modification, action ID enumeration |
