# Technical Briefing Template

Use when synthesizing 5 research lane outputs into final technical briefing. Every section mandatory — if unavailable, state "Not found — research gap" rather than omitting.

---

```markdown
# Technical Briefing: [Technology Name] v[Version]

**Generated:** [Date]
**Trigger:** [tech-fingerprint finding, passive detection, or specialist request]
**Research lanes completed:** [N/5]
**Overall confidence:** [High / Medium / Low]

---

## Executive Summary

[2-3 sentences: what technology is, role in target app, most important security implications. Readable without prior knowledge.]

---

## Architecture Overview

- **Type**: [Auth server / CMS / API gateway / Framework / Message broker / etc.]
- **Language/Runtime**: [Java / Node.js / Go / Python / .NET / etc.]
- **License**: [Open source (repo URL) / Commercial / Freemium]
- **Default ports**: [List all default ports — web UI, API, admin, debug]
- **Key endpoints**:
  - Web UI: [path]
  - API: [base path]
  - Admin: [path]
  - Health/Status: [path]
  - Debug/Metrics: [path, if any]
- **Authentication model**: [session, JWT, OAuth provider, SAML IdP, API key, etc.]
- **Data storage**: [DB type and stored data]
- **Extension system**: [Plugins, webhooks, custom scripts, middleware — each is attack surface]
- **Trust boundaries**: [Components that trust each other's output without validation]

---

## Known Vulnerability History

| CVE / Disclosure | Severity | Version Affected | Description | Patched In | PoC Available |
|-----------------|----------|-----------------|-------------|------------|--------------|
| | | | | | |

**Pattern analysis:** [CVE clustering — auth bypass? SSRF? Injection? Reveals technology's weak spots.]

---

## Technology-Specific Attack Surface

### Critical Priority (test first)

1. **[Attack vector title]**
   - **What:** [Specific endpoint, parameter, or behavior to test]
   - **Why:** [Evidence from research — CVE, spec violation, prior disclosure, or architectural weakness]
   - **How:** [Concrete test steps — what request to send, what response indicates vulnerability]
   - **Source:** [Which research lane(s) identified this]
   - **Confidence:** [High / Medium / Low]

### High Priority

1. **[Attack vector title]**
   - **What:** [...]
   - **Why:** [...]
   - **How:** [...]
   - **Source:** [...]

### Medium Priority

1. **[Attack vector title]**
   - ...

### Low Priority / Speculative

1. **[Attack vector title]**
   - ...

---

## Default-Insecure Configurations

| Setting | Default Value | Secure Value | Detection Method |
|---------|--------------|--------------|-----------------|
| [config key] | [insecure default] | [what it should be] | [request/header to check] |

---

## Common Misconfigurations

| Misconfiguration | Prevalence | Detection | Impact |
|-----------------|------------|-----------|--------|
| [pattern seen across deployments] | [Common / Occasional / Rare] | [how to detect in Caido traffic] | [what it enables] |

---

## RFC/Spec Edge Cases

| Specification | Requirement | Common Violation | Test |
|--------------|-------------|-----------------|------|
| [RFC XXXX §Y.Z] | [What MUST happen] | [What implementations commonly do wrong] | [What request to send to test this] |

---

## Prior Researcher Patterns

| Researcher / Report | Attack Pattern | Target Feature | Outcome | Adaptation |
|--------------------|---------------|----------------|---------|------------|
| [source] | [what they did] | [what they targeted] | [bounty/severity] | [how to adapt for this engagement] |

---

## Integration Notes for Specialists

- **Primary skill:** [Most relevant skill(s) — e.g., graphql-injection, broken-access-control, auth-credential]
- **Key parameters to fuzz:** [Specific fields, headers, or path segments]
- **Auth bypass angles:** [Technology-specific auth attack surface]
- **Known WAF/RASP interactions:** [Built-in security middleware, if any]
- **Credential requirements:** [Account types or permissions required for testing]

---

## Research Gaps

- [Topics where research returned no results]
- [Lanes that timed out or returned low-quality data]
- [Specific questions that remain unanswered]
- [Recommendation: manual research needed / acceptable risk / revisit if specialist returns NEEDS_MORE_INFO]

---

## Sources

1. [Verified URL — description]
2. [Verified URL — description]
...

**Unverified (removed from findings but noted for reference):**
- [URL that failed verification — what it was supposed to contain]
```
