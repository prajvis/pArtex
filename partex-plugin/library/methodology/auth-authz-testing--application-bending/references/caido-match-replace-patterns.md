# Caido Match & Replace Rule Patterns for Application Bending

## Overview

Caido's match & replace (via Workflows or Match & Replace plugin) modifies HTTP responses and requests in real-time. For application bending, response body rules are primary tool — they change server-sent data before browser processes it, revealing features, UI elements, and functionality normally hidden.

## Response Body Rules

### Boolean Flipping

| Match | Replace | Purpose |
|-------|---------|---------|
| `"false"` | `"true"` | Broad flip — enables all boolean-gated features |
| `":false` | `":true` | JSON-specific flip — avoids matching in text content |
| `"isAdmin":false` | `"isAdmin":true` | Targeted admin flag flip |
| `"isPremium":false` | `"isPremium":true` | Premium/paid feature unlock |
| `"enabled":false` | `"enabled":true` | Generic feature enablement |
| `"canEdit":false` | `"canEdit":true` | Write permission flip |
| `"canDelete":false` | `"canDelete":true` | Delete permission flip |
| `"verified":false` | `"verified":true` | Email/phone verification bypass |
| `"active":false` | `"active":true` | Account activation flip |
| `"locked":true` | `"locked":false` | Account/resource lock bypass |
| `"readonly":true` | `"readonly":false` | Read-only mode bypass |

### Role and Tier Manipulation

| Match | Replace | Purpose |
|-------|---------|---------|
| `"role":"user"` | `"role":"admin"` | Elevate role to admin |
| `"role":"viewer"` | `"role":"editor"` | Elevate from viewer to editor |
| `"tier":"free"` | `"tier":"enterprise"` | Tier escalation |
| `"plan":"basic"` | `"plan":"professional"` | Plan upgrade |
| `"READONLY"` | `"ADMIN"` | Uppercase role change |
| `"permissions":[]` | `"permissions":["admin","write","delete"]` | Permission array injection |

### Feature Flags

| Match | Replace | Purpose |
|-------|---------|---------|
| `"beta":false` | `"beta":true` | Enable beta features |
| `"experimental":false` | `"experimental":true` | Enable experimental features |
| `"featureFlags":{}` | `"featureFlags":{"newUI":true,"advancedSearch":true}` | Inject feature flags |
| `"__debug":false` | `"__debug":true` | Enable debug mode |

## Status Code Rules

| Match | Replace | Purpose |
|-------|---------|---------|
| `HTTP/1.1 403` | `HTTP/1.1 200` | Reveal forbidden content |
| `HTTP/1.1 401` | `HTTP/1.1 200` | Bypass auth checks at transport level |
| `HTTP/1.1 402` | `HTTP/1.1 200` | Bypass payment-required gates |
| `HTTP/1.1 302` | `HTTP/1.1 200` | Prevent redirect — show response body |
| `HTTP/1.1 301` | `HTTP/1.1 200` | Prevent permanent redirect |

**Note:** Changing 302 to 200 prevents browser from following redirect — intentional, allows inspection of redirect response body which sometimes contains sensitive data or tokens.

## Header Rules

### Security Header Removal

| Match (Header) | Replace | Purpose |
|----------------|---------|---------|
| `X-Frame-Options: DENY` | (remove) | Enable framing for clickjacking testing |
| `X-Frame-Options: SAMEORIGIN` | (remove) | Enable cross-origin framing |
| `Content-Security-Policy: ...` | (remove) | Remove CSP for XSS testing |
| `X-Content-Type-Options: nosniff` | (remove) | Allow MIME sniffing |
| `Strict-Transport-Security: ...` | (remove) | Remove HSTS |

### Header Addition

| Header to Add | Purpose |
|---------------|---------|
| `X-Debug: true` | Trigger verbose error responses |
| `X-Forwarded-For: 127.0.0.1` | Simulate internal network origin |
| `X-Original-URL: /admin` | Reverse proxy path override |

## Redirect Interception

1. Create rule: match `HTTP/1.1 302`, replace with `HTTP/1.1 200`
2. Browse application — redirect endpoints now display response body
3. Check for: OAuth tokens in redirect params, CSRF tokens in forms, session data in cookies
4. Re-enable redirect rule after inspection to continue normal flow

## Bulk Patterns

### Aggressive Discovery Mode

Apply simultaneously for maximum discovery:

1. `"false"` → `"true"` (all booleans)
2. `HTTP/1.1 403` → `HTTP/1.1 200` (forbidden pages)
3. `HTTP/1.1 302` → `HTTP/1.1 200` (redirect interception)
4. Remove all `X-Frame-Options` headers
5. Remove all `Content-Security-Policy` headers

**Warning:** Aggressive mode breaks application functionality. Use for initial discovery, then create targeted rules.

## Rule Targeting and Scoping

- Scope rules to target domain to avoid affecting non-target traffic
- Use path-based scoping for rules applying to specific endpoints
- Use content-type filtering to only modify JSON responses (avoid breaking HTML/CSS/JS)
- Match on specific JSON keys rather than bare values: `"isAdmin":false,"canManage"` instead of `"false"`
- Create multiple targeted rules instead of one broad rule

## Workflow Integration

1. **Before rules:** Capture complete baseline — screenshot every page, save every API response
2. **Enable rules:** Start with targeted rules (specific field flips), then broaden
3. **During rules:** Navigate systematically — every menu item, page, action
4. **After discovery:** Document each new element and associated API calls
5. **Verify server-side:** Disable rules, test discovered endpoints directly — vulnerability is server-side authorization failure, not client-side tampering

## Key Takeaways

- Boolean flipping (`false` → `true`) is highest-yield single rule — reveals admin panels, premium features, hidden functionality in most SPAs
- Status code tampering (403 → 200) reveals response bodies hidden behind access control gates
- Security header removal enables further attacks (clickjacking, XSS) rather than discovering new features
- Always scope rules to target domain
- Match & replace is discovery-only — real vulnerability is when discovered endpoints lack server-side authorization
