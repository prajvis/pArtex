# SPA State Manipulation

**ID:** `hunt-spa-state-manipulation`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies single-page application (SPA) state manipulation surface by detecting client-side authorization flags, route guard patterns, state management store exposure, and JWT tokens embedded in HTML or JavaScript responses. Any access control enforced only on the client side can be bypassed through browser devtools or an intercepting proxy.

## Detection criteria

- Client-side auth state properties in response body: `isAdmin`, `isAuthenticated`, `userRole`, `permissions` (array), `featureFlags`, `canAccess`, `hasPermission`
- SPA route guard patterns: `requiresAuth`, `canActivate` (Angular), `PrivateRoute` (React), `AuthGuard`, `beforeRouteEnter` (Vue), `authRequired`
- State management store indicators: Redux `createStore`, `Vuex.Store`, Pinia `createPinia`/`defineStore`, `__NEXT_DATA__` (Next.js), `__NUXT__` (Nuxt.js), `window.__STATE__`, `window.__INITIAL_STATE__`
- JWT tokens (eyJ... pattern with three dot-separated Base64url segments) found in HTML or JavaScript response bodies

## Signal output

- **Title:** `DETECT: SPA State Manipulation Surface`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-spa-state-manipulation:<host>:<path>`

## False positive rate

Medium

## Next steps

- Open browser devtools and inspect state objects for auth flags, role assignments, and permission arrays
- Modify client-side auth state (e.g., set `isAdmin: true`) and verify whether the server independently enforces the same restrictions
- Check `__NEXT_DATA__` or `__NUXT__` hydration payloads for sensitive data leaked to the client
- Decode any embedded JWT tokens to inspect claims, then verify whether the server validates them on each request
