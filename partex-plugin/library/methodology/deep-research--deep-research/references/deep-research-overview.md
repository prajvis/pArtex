# Deep Research Overview

## Problem

Bug bounty programs pay for technology-specific vulnerabilities, not OWASP checklist items. When hunt encounters FusionAuth, Salesforce Aura, GraphQL Yoga, or any unfamiliar technology, specialists default to generic testing. This produces diminishing returns because:

1. **Generic tests miss technology-specific attack surface.** FusionAuth has specific admin API at `/api/system-configuration` that generic crawling won't find. Salesforce Aura has `aura.token=undefined` pattern enabling unauthenticated access.
2. **Single blog post is insufficient.** Full attack surface requires: RFC edge cases vendor mishandled, default-insecure configurations, CVEs patched in prior versions, disclosed reports from other bounty hunters, architectural trust boundaries visible in source code.
3. **Specialists can't research and test simultaneously.**

## Solution

Parallel research across 5 intelligence source types, synthesized into structured technical briefing:

```
                    ┌─── Exploit Intelligence (CVEs, PoCs, nuclei templates)
                    │
                    ├─── RFC & Specification (protocol edge cases, MUST requirements)
                    │
Technology ────────►├─── Vendor Documentation (architecture, defaults, hardening)
                    │
                    ├─── Prior Disclosures (H1 reports, blog writeups, talks)
                    │
                    └─── Architecture & Internals (source code, trust boundaries)
                                            │
                                            ▼
                              Deep Research Scientist
                                            │
                                            ▼
                              Technical Briefing
                        (attack surface map for specialists)
```

## Why 5 Lanes

| Lane | What Only This Lane Finds |
|------|--------------------------|
| **Exploit Intelligence** | Exact CVE IDs with version ranges, PoC availability, Metasploit modules |
| **RFC & Specification** | MUST requirements implementations commonly skip (e.g., OAuth state parameter validation, JWT algorithm enforcement) |
| **Vendor Documentation** | Default configuration values, documented admin endpoints, hardening guide recommendations |
| **Prior Disclosures** | Attack patterns that worked against this specific technology |
| **Architecture & Internals** | Trust boundaries between components, extension points, default database schema |

## When Findings Converge

If multiple lanes flag same attack vector, confidence is high:

- Exploit Intelligence says "CVE-2023-1234 in FusionAuth admin API" + Prior Disclosures says "3 H1 reports about FusionAuth admin API BFLA" → **Proven attack vector. Test it first.**
- RFC researcher says "OAuth spec requires state parameter" + Vendor docs say "state parameter is optional in configuration" → **Spec violation by design. Test if state validation is enforced.**

## When Findings Diverge

If only one lane flags something, it may be novel — elevate single-lane findings with credible sources.

## Output Lifecycle

```
1. Technical Briefing written to ${user_config.workspace}/research/tech-briefing-{slug}.md
2. Director reads briefing and extracts:
   a. Architecture Overview → Technology context in specialist briefs
   b. Known Vulnerability History → CVE context for specialists
   c. Technology-Specific Attack Surface → DISPATCH hypotheses
   d. Default-Insecure Configurations → Known Non-Findings enrichment
3. Intelligence-analyst includes briefing in Application Model
4. Every specialist dispatched against this technology receives the briefing context
5. Post-hunt: briefing preserved for future engagements
```
