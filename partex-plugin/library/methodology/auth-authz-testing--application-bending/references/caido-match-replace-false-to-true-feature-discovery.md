# Caido Proxy Match & Replace — FALSE2TRUE for Hidden Feature Discovery and Privilege Escalation

"Use match and replace settings to escalate your user privileges and find hidden features"

## Overview

Caido Proxy match & replace modifies server responses real-time, changing feature flags `false`→`true` or roles `READONLY`→`ADMIN`. Reveals hidden UI elements, unreleased features, admin-only functionality client-side. Purely client-side, but exposed endpoints/functionality often lead to server-side vulns in unreleased/hidden features.

---

## How It Works

1. Modern web apps use feature flags + role-based response fields to control UI rendering.
2. Caido Automate / Workflows enable automatic response body mods via match & replace.
3. Changing `"false"` → `"true"` reveals feature-flagged UI.
4. Changing role IDs (`READONLY` → `ADMIN`, `BASIC` → `PROFESSIONAL`) reveals admin UI.
5. Exposed UI reveals new endpoints, API calls, functionality to test for server-side authz.

---

## Exploit / Technique

### Step 1: Configure Caido match & replace

| Type | Match | Replace |
|------|-------|---------|
| Response body | `"false"` | `"true"` |
| Response body | `READONLY` | `ADMIN` |
| Response body | `"BASIC"` | `"PROFESSIONAL"` |

### Step 2: Browse application

W/ rules active, navigate app. Hidden features, admin panels, premium functionality appear in UI.

### Step 3: Identify new attack surface

Examine newly visible UI for:
- New API endpoints in network traffic
- Hidden admin functionality (user mgmt, config pages)
- Unreleased features w/ less security hardening
- Premium features accessible w/o subscription validation

### Step 4: Test server-side authz

```http
GET /api/admin/users HTTP/1.1
Host: target.com
Cookie: regular_user_session
```

Server returns data → authz client-side only → broken access control.

---

## Reconnaissance

```
# Systematic approach:
# 1. Before enabling rules, capture baseline responses
# 2. Enable FALSE2TRUE rule and compare UI differences
# 3. Log all new API calls that appear in Caido history
# 4. Test each new endpoint without the match/replace rule
# 5. Check if server-side authorization exists independently
#
# Warning: Blanket false→true replacement can break application state
# Use targeted rules when possible (e.g., match specific feature flag names)
```

---

## Notes / Limitations

- Client-side technique — only reveals what server sends but client hides.
- Real vuln: exposed endpoints lacking server-side authz checks.
- Caution: blanket false→true can corrupt session state / trigger unintended actions.
- Most valuable on SPAs (React, Angular, Vue) heavily relying on client-side rendering decisions.
- New Relic One discovered months before public release via this technique.
- Variant: inject XSS payloads into form fields via match/replace instead of typing manually.
