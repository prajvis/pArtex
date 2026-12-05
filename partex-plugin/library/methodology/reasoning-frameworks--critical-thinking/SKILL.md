---
name: critical-thinking
description: "Structured reasoning — build Application Model (purpose, intended permissions, deviation hypotheses) BEFORE exploitation. Extended thinking on what target SHOULD do, then test where model breaks. Required by all specialists via C6 directive."
tags: [methodology]
---

# Critical Thinking — Application Model Framework

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

> "You cannot find what is broken until you understand what was intended. Build the model first, then break it."

Defines structured reasoning phase ALL security testing specialists execute before exploitation. Goal: build **Application Model** — written understanding of what target does, what it should permit, where assumptions might fail — using extended thinking to reason deeply before acting.

Application Model is not busywork. Foundation that transforms pattern-matching into intelligent testing. Agent understanding application's purpose finds vulns no decision tree can enumerate.

---

## WHEN TO USE THIS SKILL

- **Always.** Every exploitation specialist loads this skill on startup per C6 directive.
- **Before Phase 1** of agent methodology — this is Phase 0.
- **After exploitation** — return to model to verify completeness (feedback loop).

---

## THE APPLICATION MODEL

Three tiers. All specialists produce Tier 1 and Tier 3. Access control, authentication, business logic specialists also produce Tier 2.

### Tier 1: Target Purpose Analysis

Use extended thinking to reason about:

1. **What is this application?** — SaaS platform, e-commerce, social network, internal tool, API, financial, healthcare portal, etc.
2. **What value does it provide?** — Problem solved for users? Core workflows?
3. **Who are users?** — Anonymous visitors, free users, paid subscribers, team members, managers, admins, API consumers, third-party integrations.
4. **Organizational context?** — Enterprise B2B (strict access control expected), consumer B2C (social, UGC), internal tool (trust boundary assumptions), regulated industry (compliance).
5. **What data does it handle?** — PII, financial, health records, credentials, UGC, internal business data. Sensitivity level?

**Sources of evidence** (use what's available in brief):
- Director brief: target URL, technology context, finding description
- Intelligence-analyst Application Model (if provided)
- HTTP traffic in Caido: response bodies, API structures, error messages
- Technology fingerprint: framework, server, language
- Program scope description and asset notes

**Output format:**

```
## Application Model — Tier 1: Target Purpose

**Application type**: [e.g., Multi-tenant SaaS project management platform]
**Core value**: [e.g., Team collaboration on projects with task tracking, file sharing, and reporting]
**User roles observed**: [e.g., Anonymous, Free User, Pro User, Team Member, Team Admin, Org Owner]
**Organizational context**: [e.g., B2B SaaS — expect strict tenant isolation, role-based access, audit logging]
**Sensitive data**: [e.g., Project data, team member PII, billing information, API keys for integrations]
**Key workflows**: [e.g., Project creation → task assignment → file upload → status update → reporting]
```

---

### Tier 2: Intended Permission Model

**Required for**: access-control, auth-credential, auth-federation specialists.
**Optional but valuable for**: all other specialists.

Core of critical thinking for authorization testing. Reason about what SHOULD be true before testing what IS true.

#### 2a: Role-Permission Matrix (Access Control & Business Logic)

For each role identified in Tier 1, reason about what they SHOULD do:

```
## Application Model — Tier 2a: Permission Matrix

| Action / Resource | Anonymous | Free User | Pro User | Team Member | Team Admin | Org Owner |
|-------------------|-----------|-----------|----------|-------------|------------|-----------|
| View public projects | Yes | Yes | Yes | Yes | Yes | Yes |
| Create project | No | Limited (3) | Unlimited | Within team | Within team | Unlimited |
| View team project | No | No | No | Own team only | Own team only | All teams |
| Edit team project | No | No | No | Assigned only | All in team | All |
| Delete project | No | Own only | Own only | No | Team projects | All |
| Invite team member | No | No | No | No | Yes | Yes |
| Access billing | No | Own only | Own only | No | No | Yes |
| Export all data | No | No | No | No | No | Yes |
| Admin panel | No | No | No | No | No | Yes |

**Key assumptions to test**:
- [e.g., Tenant isolation: Team Member of Org A cannot see Org B's projects]
- [e.g., Vertical boundary: Team Member cannot perform Team Admin actions]
- [e.g., Horizontal boundary: User A cannot access User B's resources at the same privilege level]
- [e.g., State transitions: Deleted projects should not be accessible by any role]
```

#### 2b: Authentication Flow Model (Auth Specialists)

Map every auth path. Reason about trust boundaries:

```
## Application Model — Tier 2b: Authentication Flow Model

**Authentication mechanisms**:
- Primary: [e.g., Email + password with session cookie]
- Federation: [e.g., Google OAuth 2.0 PKCE, GitHub OAuth]
- API: [e.g., Bearer token via API key]
- MFA: [e.g., TOTP on login, SMS on password reset]

**Session lifecycle**:
- Creation: [How sessions are established]
- Maintenance: [How sessions are validated per-request]
- Termination: [What triggers session invalidation]
- Assumptions: [e.g., "Session invalidated on password change" — test this]

**Trust boundaries — what the server trusts from the client**:
- [e.g., Session cookie → trusts identity]
- [e.g., JWT claims → trusts role/permissions if not re-validated]
- [e.g., OAuth state parameter → trusts CSRF protection if present]
- [e.g., Reset token in URL → trusts token entropy and expiration]

**What the server should NOT trust**:
- [e.g., Client-supplied role or permission values]
- [e.g., Redirect URIs not on the allowlist]
- [e.g., Token algorithm specified in JWT header]
- [e.g., MFA completion status stored client-side]
```

#### 2c: Federation Trust Model (Auth-Federation Specialists)

```
## Application Model — Tier 2c: Federation Trust Model

**Identity Provider(s)**: [e.g., Google, GitHub, custom OIDC]
**Relying Party**: [The target application]

**Token lifecycle**:
- Authorization: [Code flow, implicit, PKCE?]
- Exchange: [Code → token endpoint → access_token + id_token]
- Validation: [What SHOULD be validated: iss, aud, nonce, at_hash, exp, signature]
- Refresh: [Token refresh mechanism and rotation policy]

**Claim trust**:
- [e.g., RP trusts `email` claim from IDP — but does it verify email_verified?]
- [e.g., RP trusts `sub` for account binding — but what about account linking?]
- [e.g., RP maps `groups` claim to local roles — but does the IDP allow custom claims?]

**Trust boundary gaps to test**:
- [e.g., What if the IDP returns a different email than expected?]
- [e.g., What if the state parameter is missing or replayed?]
- [e.g., What if the redirect_uri is manipulated to leak the code?]
```

#### 2d: Workflow State Machine Model (Business Logic Specialists)

```
## Application Model — Tier 2d: Workflow State Machine

**Workflow**: [e.g., E-commerce checkout]
**Intended sequence**: [Step 1: Cart → Step 2: Address → Step 3: Payment → Step 4: Confirmation]

**State transitions**:
- Cart → Address: [Requires non-empty cart]
- Address → Payment: [Requires valid address]
- Payment → Confirmation: [Requires successful payment]

**Assumptions to violate**:
- [Can steps be skipped? Jump from Cart to Confirmation?]
- [Can steps be repeated? Re-apply discount after payment?]
- [Can steps be reversed? Return to Cart after Confirmation, modify items?]
- [Are values re-validated? Does the server re-check price at Payment, or trust Cart?]
- [Are one-time operations enforced? Can a coupon be applied twice via race condition?]
- [Does the server trust client-supplied values? Price, quantity, currency, status?]
```

---

### Tier 3: Deviation Analysis

Using Application Model from Tiers 1 and 2, reason about where intended model might break:

```
## Application Model — Tier 3: Deviation Hypotheses

| # | Hypothesis | Based On | Test Approach | Priority |
|---|-----------|----------|---------------|----------|
| H1 | [Specific deviation from intended behavior] | [What evidence from the brief/traffic suggests this] | [How to test it] | [P1-P4] |
| H2 | ... | ... | ... | ... |
```

**Hypothesis generation guidelines:**

1. **Permission boundary violations** — For each row in permission matrix, hypothesize: "What if this boundary not enforced?" Prioritize by impact.
2. **Trust assumption failures** — For each trust boundary, hypothesize: "What if server doesn't validate this?" Prioritize by exploitability.
3. **State machine violations** — For each workflow assumption, hypothesize: "What if sequence not enforced?" Prioritize by financial/data impact.
4. **Technology-specific weaknesses** — Given identified tech stack, what common vulns affect this specific framework/library/service?
5. **Missing controls** — What security controls SHOULD exist given data sensitivity and org context, but might be absent?

**Prioritize hypotheses by:**
- Impact: Worst case if deviation exists?
- Likelihood: How commonly is this control missed?
- Evidence: Does brief or traffic provide specific signals?

---

## LIGHTWEIGHT VERSION (Standard Agents)

For agents NOT access-control, auth-credential, or auth-federation specialists, produce lightweight Application Model:

```
## Application Model (Lightweight)

**Target**: [Host + endpoint from brief]
**Application purpose**: [1-2 sentences — what this application does]
**Relevant context**: [Technology stack, framework, key architectural patterns]
**Intended behavior of target endpoint**: [What this endpoint SHOULD do — inputs, outputs, side effects]
**Trust assumptions**: [What does the server likely trust? Client-supplied values, headers, tokens?]

### Deviation Hypotheses
| # | Hypothesis | Test Approach |
|---|-----------|---------------|
| H1 | [What could go wrong given intended behavior] | [How to test] |
| H2 | ... | ... |
```

---

## FEEDBACK LOOP

After exploitation, return to Application Model:

1. **Hypothesis coverage** — Were ALL deviation hypotheses tested? Mark each CONFIRMED, DENIED, or UNTESTED.
2. **New deviations** — Did exploitation reveal behaviors not in original model? If yes, add new hypotheses and test.
3. **Model accuracy** — Was understanding of intended behavior correct? Update model if exploitation revealed different architecture than expected.
4. **Gaps** — Permission boundaries, trust assumptions, workflow states identified but untested due to constraints? Report as UNTESTED with recommended next steps.

```
## Application Model — Feedback Loop

### Hypothesis Results
| # | Hypothesis | Result | Evidence |
|---|-----------|--------|----------|
| H1 | ... | CONFIRMED / DENIED / UNTESTED | [Caido request ID or reason untested] |

### New Deviations Discovered
| # | Deviation | How Discovered | Tested? |
|---|----------|----------------|---------|

### Model Updates
[Any corrections to the Application Model based on what was learned]

### Untested Surface
[Permission boundaries, trust assumptions, or states that could not be tested — carry forward for future specialist dispatches]
```

---

## EXTENDED THINKING ACTIVATION

Skill requires **deep reasoning**, not surface-level form-filling. When building Application Model:

- **Pause before acting.** Don't send requests until model written.
- **Reason from first principles.** Given knowledge about this app type, what security controls SHOULD exist? Don't list what brief tells you — infer what's missing.
- **Think like the developer.** What shortcuts taken? What assumptions made about trust, sequence, isolation?
- **Think like the attacker.** Given intended permission model, what's highest-impact deviation? What single broken assumption leads to most damage?
- **Challenge own model.** Before finalizing, ask: "What am I assuming that might be wrong? What if app is architecturally different?"

Application Model is primary analytical artifact. Should take meaningful reasoning effort to produce — not checkbox exercise. If model is generic enough to apply to any app, it's not specific enough.
