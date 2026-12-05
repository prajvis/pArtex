---
name: deep-research
description: "Parallel multi-agent research vs unfamiliar tech stacks. Spawns 3-5 researchers across exploit DBs, RFCs, vendor docs, prior disclosures, web — synthesizes tech briefing. USE WHEN deep research, unfamiliar stack, attack surface research."
tags: [methodology, intelligence, research]
---

# Deep Research — Parallel Security Intelligence for Unfamiliar Technology

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**


> "A single blog post doesn't cover the RFC edge cases, vendor-specific behaviors, published exploit chains, or prior H1 disclosures that inform where the real attack surface is. Hunting against unfamiliar technology without deep context leads to surface-level testing."

Spawns 3-5 parallel researcher agents, each targeting different intelligence source type. Return independently. Synthesis pass produces structured technical briefing transforming unknown tech stack into actionable attack surface map.

**Problem:** When director or intelligence-analyst encounters unfamiliar tech (e.g., FusionAuth, React Markdown, Salesforce Lightning, GraphQL Yoga, Strapi CMS), specialists dispatched with shallow context. Test OWASP Top 10 checklist items instead of tech-specific vulns that pay bounties. This skill closes knowledge gap before specialists dispatched.

**Solution:** Parallel research across 5 source types, synthesized by Deep Research Scientist into technical briefing. Briefing becomes part of Application Model, included in every specialist brief for that technology.

---

## WHEN TO DEPLOY

Deploy deep-research when ANY of these conditions met:

1. **Unfamiliar technology detected**: tech-fingerprint or passive detection identifies framework/platform hunt hasn't encountered (FusionAuth, Keycloak, Strapi, Directus, GraphQL Yoga, Hasura, Supabase, etc.)
2. **Complex platform identified**: Salesforce, ServiceNow, SAP, Oracle, Workday — platforms with deep architecture requiring specialized knowledge
3. **Non-standard auth system**: Custom OAuth implementations, SAML federations, proprietary session management
4. **Niche protocol or format**: WebSocket sub-protocols, gRPC-Web, Server-Sent Events, GraphQL subscriptions, MQTT over WebSocket
5. **Specialist returns NEEDS_MORE_INFO**: Specialist couldn't exploit finding because they lacked architectural understanding of target tech

**Do NOT deploy for well-understood technology** (standard WordPress, basic React SPA, vanilla Express.js API) unless specialist explicitly requests.

---

## WORKFLOW ROUTING

| Trigger | Workflow |
|---------|----------|
| Full parallel research with synthesis (3-5 agents, ~60-120 seconds) | `procedures/Investigate.md` |
| Quick single-agent lookup (1 agent, ~15-30 seconds) | `procedures/QuickLookup.md` |

## QUICK REFERENCE

| Workflow | Agents | Speed | Output |
|----------|--------|-------|--------|
| **INVESTIGATE** | 5 parallel researchers + synthesis | ~60-120 sec | Full technical briefing |
| **QUICK LOOKUP** | 1 researcher | ~15-30 sec | Targeted answer on specific question |

---

## THE FIVE RESEARCH LANES

Each researcher agent targets different intelligence source type. Run in parallel, return independently.

| # | Lane | Agent Focus | What It Finds |
|---|------|-----------|--------------|
| 1 | **Exploit Intelligence** | Known CVEs, published exploits, PoC code, exploit-db entries, nuclei templates | What vulnerabilities have been found before in this exact technology and version |
| 2 | **RFC & Specification** | Protocol RFCs, OAuth/OIDC specs, API specifications, standard edge cases | What the spec says MUST happen vs what implementations commonly get wrong |
| 3 | **Vendor Documentation** | Official docs, architecture guides, configuration references, security hardening guides, changelogs | How the technology is designed to work, default configurations, known security features and their bypass potential |
| 4 | **Prior Disclosures** | HackerOne reports, Bugcrowd disclosures, blog writeups, conference talks, security advisories | What other researchers have found, which attack patterns worked, which were patched |
| 5 | **Architecture & Internals** | Source code (if open-source), architecture diagrams, data flow documentation, plugin/extension systems | How the technology is built internally, trust boundaries, extension points, default-insecure patterns |

### Lane Output Format

Each researcher returns structured report:

```markdown
## [Lane Name] Research — [Technology]

### Key Findings
1. [Finding with source URL]
2. [Finding with source URL]
...

### Attack Surface Implications
- [How this finding translates to testable attack surface]

### Specific Endpoints/Paths/Patterns
- [Concrete paths, parameters, or behaviors to test]

### Confidence
- High / Medium / Low (based on source quality and recency)
```

---

## SYNTHESIS: THE DEEP RESEARCH SCIENTIST

After all researchers return (or after 3-minute timeout), Deep Research Scientist synthesizes results into single technical briefing. Scientist does NOT average or blend — produces structured attack surface map.

**Synthesis rules:**
- Findings confirmed by 2+ lanes are HIGH confidence
- Findings from single lane with credible source (CVE, RFC, official docs) are MEDIUM confidence
- Findings from single lane with only blog/writeup sources are LOW confidence — flag for verification
- Contradictions between lanes explicitly noted (e.g., vendor docs say "fixed in v3.2" but exploit-db has PoC for v3.2.1)
- Output is **attack surface map**, not literature review — every finding must translate to "test this specific thing"

---

## OUTPUT: TECHNICAL BRIEFING FORMAT

Final output is structured document feeding directly into Application Model and specialist briefs.

```markdown
# Technical Briefing: [Technology Name] v[Version]

## Executive Summary
[2-3 sentences: what this technology is, what it does, why it matters for this engagement]

## Architecture Overview
- **Type**: [Auth server / CMS / API gateway / Framework / etc.]
- **Language**: [Java / Node.js / Go / Python / etc.]
- **Default ports**: [8080, 443, etc.]
- **Key endpoints**: [Admin panel, API base, health check, etc.]
- **Authentication model**: [Session-based / JWT / OAuth provider / SAML / etc.]
- **Data storage**: [PostgreSQL, MongoDB, Redis, etc.]
- **Extension system**: [Plugins, webhooks, custom scripts, etc.]

## Known Vulnerability History
| CVE / Disclosure | Severity | Version Affected | Description | Patched In | PoC Available |
|-----------------|----------|-----------------|-------------|------------|--------------|
| [CVE-XXXX-YYYY] | [P1-P4] | [versions] | [brief] | [version] | [yes/no] |

## Technology-Specific Attack Surface

### High Priority (test immediately)
1. **[Attack vector]** — [What to test, specific endpoint/path, expected behavior]
   - Evidence: [Which research lane found this, source URL]
   - Known bypasses: [If any]

2. **[Attack vector]** — [...]

### Medium Priority (test after high priority)
1. **[Attack vector]** — [...]

### Low Priority (test if time permits)
1. **[Attack vector]** — [...]

## Default-Insecure Configurations
- [Config setting that is insecure by default and commonly left unchanged]
- [Config setting] — Check via: [specific request or header to observe]

## Common Misconfigurations
- [Misconfiguration pattern seen across deployments]
- [Misconfiguration] — Detect via: [how to identify in Caido traffic]

## RFC/Spec Edge Cases
- [Behavior that the spec requires but implementations commonly skip]
- [Edge case] — Test: [specific request to send]

## Prior Researcher Patterns
- [Attack patterns that worked in disclosed reports]
- [Pattern] — Adapt: [how to apply to this target]

## Integration Notes for Specialists
- **Recommended skill**: [Which skill(s) are most relevant]
- **Key parameters to fuzz**: [Specific fields/headers]
- **Auth bypass angles**: [Technology-specific auth attack surface]
- **Known WAF interactions**: [If the technology has built-in WAF/RASP]

## Research Confidence
- **Overall**: [High / Medium / Low]
- **Gaps**: [What we couldn't find — topics for manual research]
- **Staleness risk**: [If findings are based on old versions, note this]

## Sources
[Numbered list of verified URLs from all research lanes]
```

---

## INTEGRATION INTO THE INTELLIGENCE FLOW

### As a Standalone Skill (dispatched by director)

Director dispatches deep-research when tech-fingerprint identifies unfamiliar tech:

```
Phase 1b → tech-fingerprint detects "FusionAuth v1.47"
Phase 1c → director dispatches deep-research for "FusionAuth v1.47"
         → 5 parallel researchers return
         → Deep Research Scientist produces technical briefing
         → Briefing written to ${user_config.workspace}/research/tech-briefing-fusionauth.md
         → Director includes briefing in ALL specialist briefs for that host
```

**Output location:** `${user_config.workspace}/research/tech-briefing-{technology}.md`

### As an Intelligence-Analyst Sub-Pass

Intelligence-analyst can invoke deep-research during Pass 4 when identifying unfamiliar tech in traffic it's analyzing:

```
Pass 1-3 → Analyst observes unfamiliar technology indicators in headers/responses
Pass 4   → Loads deep-research skill
         → Dispatches parallel researchers for the identified technology
         → Includes briefing findings in DISPATCH hypotheses (source: RESEARCH)
         → Includes briefing in Application Model output
Pass 5   → DISPATCH hypotheses tagged with source: RESEARCH
```

### Enriching Specialist Briefs

Technical briefing enriches specialist briefs via two paths:

1. **Application Model**: "Architecture Overview" and "Technology-Specific Attack Surface" sections added to Application Model at `${user_config.workspace}/dossiers/<cluster-slug>/application-model.md`

2. **Technology context field**: Director extracts "Known Vulnerability History" and "Default-Insecure Configurations" sections into specialist brief's **Technology context** field

3. **Known Non-Findings**: "Common Misconfigurations" section helps distinguish intentional behavior from vulnerable behavior

---

## RELATED SKILLS AND AGENTS

| Skill / Agent | Path | Relationship |
|---------------|------|-------------|
| **tech-fingerprint** (agent) | `~/.claude/agents/tech-fingerprint/tech-fingerprint.md` | Identifies technologies and versions. Its output triggers deep-research deployment. Deep-research provides the architectural context that tech-fingerprint's CPE/CVE inventory lacks. |
| **intelligence-analyst** (agent) | `~/.claude/agents/intelligence-analyst/intelligence-analyst.md` | Can invoke deep-research during Pass 4 for unfamiliar technology observed in traffic. Deep-research output feeds into the analyst's Application Model. |
| **critical-thinking** | `${CLAUDE_PLUGIN_ROOT}/skills/critical-thinking/SKILL.md` | Application Model framework. Deep-research briefings are structured to feed directly into Tier 1 (Target Purpose) and Tier 3 (Deviation Hypotheses) of the Application Model. |
| **gap-analysis** | `${CLAUDE_PLUGIN_ROOT}/skills/gap-analysis/SKILL.md` | Sibling intelligence skill. Gap-analysis finds untested endpoints; deep-research provides context on WHY those endpoints matter for the specific technology. |
| **behavioural-analysis** | `${CLAUDE_PLUGIN_ROOT}/skills/behavioural-analysis/SKILL.md` | Sibling intelligence skill. Behavioural-analysis detects anomalies; deep-research explains whether those anomalies are expected for the technology or genuine vulnerabilities. |
