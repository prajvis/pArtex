# Hidden Functionality Discovery via Response Tampering

## Overview

Modern web apps use API responses to control client-side rendering — which features to show, which menus to display, which actions to enable. Tampering with these responses via proxy match & replace reveals hidden features. Each discovered feature represents new attack surface: undocumented API endpoints, admin functionality, premium features, unreleased capabilities with potentially weaker security hardening.

## Methodology

### Step 1: Capture Baseline Response

Before enabling any match & replace rules:

1. Browse entire application; document all visible pages, menus, buttons, API endpoints
2. Save representative API responses, particularly:
 - User profile/settings endpoints (role, permissions, feature flags)
 - Application configuration endpoints (global feature flags)
 - Navigation/menu endpoints (UI structure definitions)
3. Screenshot every page for comparison

### Step 2: Identify Tamper Candidates

In captured responses, identify fields controlling rendering:

**Boolean fields:**
```json
{
  "isAdmin": false,
  "isPremium": false,
  "canAccessReports": false,
  "betaFeatures": false,
  "debugMode": false
}
```

**Enum/string fields:**
```json
{
  "role": "viewer",
  "tier": "free",
  "plan": "basic",
  "accessLevel": "restricted"
}
```

**Array fields:**
```json
{
  "permissions": ["read"],
  "features": ["basic-search"],
  "modules": ["dashboard"]
}
```

**Object fields:**
```json
{
  "featureFlags": {
    "newCheckout": false,
    "aiAssistant": false,
    "bulkExport": false
  }
}
```

### Step 3: Create Targeted Match & Replace Rules

1. Start with highest-impact fields (isAdmin, role, permissions)
2. Enable one rule at a time to isolate which change reveals which feature
3. Document mapping: field change → UI change → API endpoints revealed

### Step 4: Navigate with Rules Active

Systematically revisit every page:

1. Check navigation menus for new items
2. Check settings pages for new options
3. Check dashboards for new widgets or data
4. Check action menus (right-click, dropdown) for new actions
5. Monitor Caido HTTP history for new API calls

### Step 5: Document Discovered Features

| Discovery | API Endpoint | Method | Parameters | Auth Required? |
|-----------|-------------|--------|-----------|----------------|
| "Admin Panel" menu item | `/api/admin/dashboard` | GET | None | Test without auth |
| "Export All" button | `/api/export?format=csv&all=true` | POST | format, scope | Test as low-priv user |
| "User Management" page | `/api/admin/users` | GET | page, limit | Test without auth |

## Common Discovery Patterns

### Feature Flags in Configuration Responses

Many SPAs fetch configuration object at startup:

```
GET /api/config HTTP/1.1
```

```json
{
  "features": {
    "newUI": false,
    "advancedSearch": false,
    "bulkOperations": false,
    "apiAccess": false,
    "webhooks": false,
    "customBranding": false,
    "ssoLogin": false,
    "auditLog": false
  }
}
```

Flip each to `true` — reveals UI and endpoints. Unreleased features (`newUI`) often less tested and may contain vulnerabilities.

### Role-Gated UI Components

```javascript
// React example — rendered when user.role === 'admin'
{user.role === 'admin' && <AdminPanel />}

// Angular example — shown when isAdmin is true
<div *ngIf="isAdmin">Admin Controls</div>
```

Tampering role/flag causes these components to render, revealing API dependencies.

### A/B Test Flags

```json
{
  "experiments": {
    "new_checkout_flow": "control",
    "redesigned_profile": "control",
    "ai_recommendations": "control"
  }
}
```

Changing `"control"` to `"treatment"` reveals treatment variant with potentially different, less hardened API endpoints.

### Beta Feature Toggles

```json
{
  "betaAccess": false,
  "earlyAccess": [],
  "previewFeatures": {}
}
```

Beta flags — high-value targets because:
- Less security review than GA features
- May have debug logging enabled
- May have relaxed rate limiting
- May expose internal APIs for development convenience

## Impact Assessment

For each discovered endpoint, test:

1. **Authorization** — Does endpoint check actual role/permissions server-side?
2. **Authentication** — Does endpoint require any authentication?
3. **Input validation** — Do new endpoints have same validation rigor as established ones?
4. **Rate limiting** — Are new/beta endpoints rate-limited?
5. **Data exposure** — Do admin endpoints expose sensitive data to regular users?

## Key Takeaways

- Hidden features not truly hidden — client-side code to render them is shipped to every user; only API response data controls visibility
- Configuration and user profile endpoints are highest-yield tampering targets — they control most UI state
- Unreleased and beta features are most valuable discoveries — often weaker security controls
- Discovery phase (finding new endpoints via UI changes) is separate from exploitation phase (testing those endpoints for actual authorization flaws)
- Always document complete chain: which field tampered → which UI element appeared → which API endpoint called → whether server-side authorization exists
