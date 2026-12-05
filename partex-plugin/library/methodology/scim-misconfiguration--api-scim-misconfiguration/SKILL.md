---
name: api-scim-misconfiguration
description: "Test SCIM endpoint misconfigs — user enumeration, privesc via attribute manipulation, bulk exfil, unauth account provisioning. Use for /scim/v2/ endpoints, SCIM bearer tokens, IdP integrations (Okta, Azure AD, OneLogin, Ping). Directory exfiltration."
tags: [worker]
---

# SCIM Misconfiguration

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

SCIM (System for Cross-domain Identity Management) endpoints expose identity provisioning APIs allowing CRUD on user accounts and groups. Misconfigurations in auth, authz, filtering, attribute handling let attackers enumerate entire user directory, escalate privileges by manipulating role attributes, exfiltrate PII in bulk, create backdoor admin accounts — often bypassing app's own access controls entirely.

## Reconnaissance & Detection

- Probe for SCIM v2 endpoints: `/scim/v2/Users`, `/scim/v2/Groups`, `/scim/v2/ServiceProviderConfig`, `/scim/v2/Schemas`, `/scim/v2/ResourceTypes`
- Check for SCIM v1 legacy endpoints: `/scim/Users`, `/scim/Groups`
- Test auth: send requests without credentials, with expired tokens, with tokens from other tenants
- Inspect `/ServiceProviderConfig` for supported operations (patch, bulk, filter, sort, changePassword)
- Inspect `/Schemas` to enumerate all available user and group attributes including custom extensions
- Check if SCIM endpoint is on same origin as main app or separate subdomain
- Look for SCIM bearer tokens in client-side code, mobile apps, CI/CD configs, env variables
- Test whether SCIM API enforces same RBAC as main app

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|------------------------|-----------|-----------|
| `/scim/v2/Users` returns 200 without authentication | Unauthenticated user enumeration and PII exfiltration | See references |
| SCIM token found in client-side code or CI/CD logs | Token theft → full SCIM API access (CRUD on all users) | See references |
| `filter` parameter accepted (e.g., `userName eq "admin"`) | User enumeration via filter injection — extract emails, roles, attributes | See references |
| `PATCH /scim/v2/Users/{id}` accepted for role/group attributes | Privilege escalation via attribute manipulation (set admin role) | See references |
| `POST /scim/v2/Users` creates new accounts | Backdoor account provisioning — create admin user directly | See references |
| Bulk endpoint (`/scim/v2/Bulk`) enabled | Mass operations — bulk user export or bulk privilege escalation | See references |
| `startIndex` and `count` pagination accepted on `/Users` | Full directory exfiltration via paginated enumeration | See references |
| Custom schema extensions visible in `/Schemas` | Manipulate custom attributes (department, cost center, entitlements) | See references |
| SCIM API on different subdomain from main app | CORS or network-level access control bypass possible | See references |
| ETag / `meta.version` not enforced on PATCH/PUT | Race condition — concurrent attribute modifications without conflict detection | See references |

## Methodology

1. **Discover SCIM endpoints** — Probe standard SCIM v2 paths. Check `/ServiceProviderConfig` and `/Schemas` for supported features and attribute definitions.
2. **Test auth and authz** — Attempt unauthenticated access. Test with low-privilege tokens. Verify tenant isolation if multi-tenant.
3. **Enumerate users** — Use `filter` param with operators (`eq`, `co`, `sw`, `gt`) to extract user attributes. Paginate with `startIndex` and `count` to dump full directory.
4. **Test attribute manipulation** — PATCH user records to modify role, group membership, `active` status, email, custom extension attributes. Verify whether changes propagate to app's access control.
5. **Test account provisioning** — POST new users with elevated roles. Check if provisioned accounts can authenticate to main app.
6. **Test bulk operations** — If `/Bulk` enabled, attempt bulk GET (mass export) and bulk PATCH (mass privilege escalation).
7. **Test group manipulation** — Add attacker user to privileged groups via `PATCH /scim/v2/Groups/{id}`. Check nested group membership.
8. **Document PoC** — Show SCIM request, resulting user/group state change, app-level impact (e.g., login as provisioned admin).

> **Adapt to context.** Methodology = starting framework, not rigid checklist. Target-specific knowledge (architecture, framework, observed behaviour, prior findings) overrides — re-prioritise, skip, or modify techniques. If documented techniques yield nothing, step back: target's tech stack, unusual behaviours observed, untested attack variations for this vuln class? Generate and test those hypotheses before concluding.

## Technique Reference Index

### Standards & Specifications

| Reference | Covers |
|-----------|--------|
| [rfc7643-scim-core-schema.md](references/rfc7643-scim-core-schema.md) | SCIM Core Schema — User, Group, EnterpriseUser resource definitions, attribute types, mutability rules, multi-valued attribute semantics |
| [rfc7644-scim-protocol.md](references/rfc7644-scim-protocol.md) | SCIM Protocol — CRUD operations, filtering, pagination, bulk operations, error handling, auth requirements |
