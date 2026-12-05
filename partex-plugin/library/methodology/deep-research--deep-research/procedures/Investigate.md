# Investigate Workflow

Full parallel research with 5 researcher agents and synthesis by the Deep Research Scientist.

## Voice Notification

```bash
curl -s -X POST http://localhost:8888/notify \
  -H "Content-Type: application/json" \
  -d '{"message": "Running the Investigate workflow in the deep-research skill to research unfamiliar technology for the hunt"}' \
  > /dev/null 2>&1 &
```

Running the **Investigate** workflow in the **deep-research** skill to research unfamiliar technology...

## Prerequisites

- Technology name and version (e.g., "FusionAuth v1.47", "React Markdown v9", "Salesforce Aura")
- Context: why this technology was detected (tech-fingerprint finding, passive detection, header observation)
- Optional: specific questions to answer (e.g., "What auth bypass patterns exist?", "What are the default admin endpoints?")

## Execution

### Step 1: Formulate Research Queries

Before launching researchers, use deep thinking to generate targeted queries for each lane. Generic queries produce generic results. Queries must be specific to the technology AND the security context.

**Example for "FusionAuth v1.47":**

| Lane | Query |
|------|-------|
| Exploit Intelligence | "FusionAuth CVE exploit proof of concept" + "FusionAuth security vulnerability disclosure" |
| RFC & Specification | "OAuth 2.0 PKCE implementation edge cases" + "FusionAuth SAML assertion validation" |
| Vendor Documentation | "FusionAuth v1.47 API reference authentication endpoints" + "FusionAuth security configuration hardening guide" |
| Prior Disclosures | "FusionAuth HackerOne report" + "FusionAuth bug bounty writeup" + "site:hackerone.com FusionAuth" |
| Architecture & Internals | "FusionAuth architecture diagram data flow" + "FusionAuth GitHub source code security" + "FusionAuth plugin system webhooks" |

### Step 2: Launch 5 Researcher Agents in Parallel

Launch ALL researchers in a single message using the Agent tool. Each researcher gets one focused lane.

**Agent 1 — Exploit Intelligence Researcher:**
```
You are a security researcher focused on KNOWN EXPLOITS for [TECHNOLOGY] [VERSION].

Search for:
- CVEs affecting [TECHNOLOGY] (any version) — note which are patched and which aren't
- Exploit-DB entries and PoC code
- Nuclei templates targeting [TECHNOLOGY]
- Security advisories from the vendor
- Metasploit modules

For each finding, include:
- CVE ID or reference
- Affected versions
- Whether a PoC is publicly available
- Whether it's been patched and in which version
- The specific endpoint/parameter/behavior that's vulnerable

Return structured findings. Be thorough — check multiple sources. Do NOT fabricate CVE IDs.
```

**Agent 2 — RFC & Specification Researcher:**
```
You are a protocol and specification analyst researching [TECHNOLOGY] [VERSION].

Search for:
- Which RFCs/specs does [TECHNOLOGY] implement? (OAuth 2.0, OIDC, SAML, JWT, etc.)
- What MUST/SHOULD requirements do implementations commonly violate?
- What edge cases in the spec are frequently mishandled?
- What optional security features exist that deployments commonly skip?
- What are the known implementation pitfalls for this spec?

For each finding, include:
- The specific RFC section or spec requirement
- What compliant behavior should look like
- What non-compliant behavior looks like (and how to test for it)
- Real-world examples of this spec violation being exploited

Focus on ACTIONABLE spec violations, not theoretical concerns.
```

**Agent 3 — Vendor Documentation Researcher:**
```
You are a vendor documentation analyst researching [TECHNOLOGY] [VERSION].

Search the official documentation for:
- Architecture overview and data flow
- All API endpoints (especially admin, config, health, debug)
- Authentication and authorization model
- Default configuration values (especially security-relevant ones)
- Security hardening guide (what they recommend changing = what's insecure by default)
- Changelog/release notes for security fixes (reveals what was vulnerable)
- Plugin/extension/webhook system (extension points = attack surface)
- Known limitations or security caveats they document

For each finding, include:
- The specific documentation URL
- The security implication
- Concrete test approach (what endpoint to hit, what parameter to check)

Focus on DEFAULT configurations and documented security features — these reveal what the vendor considers the attack surface.
```

**Agent 4 — Prior Disclosures Researcher:**
```
You are a vulnerability disclosure researcher focused on [TECHNOLOGY].

Search for:
- HackerOne disclosed reports mentioning [TECHNOLOGY]
- Bugcrowd disclosed reports mentioning [TECHNOLOGY]
- Blog writeups of vulnerabilities found in [TECHNOLOGY]
- Conference talks (DEF CON, Black Hat, BSides) about [TECHNOLOGY] security
- Security audit reports for [TECHNOLOGY] (if publicly available)
- Twitter/X threads from security researchers about [TECHNOLOGY]

For each finding, include:
- What vulnerability was found
- What attack pattern was used
- What endpoint/feature was targeted
- Whether it was patched (and if the patch was complete)
- What bounty was paid (if disclosed)
- How to adapt this attack pattern to a current engagement

Focus on PATTERNS, not just individual bugs. If 3 researchers found IDOR in the user API, that's a pattern worth testing.
```

**Agent 5 — Architecture & Internals Researcher:**
```
You are a software architecture analyst researching [TECHNOLOGY] [VERSION].

Search for:
- Source code repository (GitHub, GitLab) — if open source
- Architecture diagrams and system design documentation
- Data flow between components (frontend → API → database → cache)
- Trust boundaries between internal services
- Extension/plugin architecture (how third-party code runs)
- Default database schema (what tables, what relationships)
- Internal API surface (admin APIs, health endpoints, metrics)
- Dependency list (what libraries, what versions — transitive vulnerability surface)

For each finding, include:
- How this architectural detail translates to attack surface
- What trust assumptions exist between components
- What happens when those trust assumptions are violated
- Specific paths/endpoints/parameters exposed by the architecture

Focus on TRUST BOUNDARIES — where one component trusts another's output without validation.
```

### Step 3: Collect Results (3-MINUTE TIMEOUT)

- All 5 researchers run in parallel
- Most return within 30-90 seconds
- **HARD TIMEOUT: 3 minutes** — proceed with whatever has returned
- Note non-responsive researchers and their lane (the gap may be significant)

### Step 4: Deep Research Scientist Synthesis

After results arrive, synthesize into the Technical Briefing format defined in SKILL.md.

**Synthesis priorities:**
1. **Cross-lane confirmation**: If exploit intelligence AND prior disclosures both flag the same attack vector, it's HIGH confidence and HIGH priority
2. **Spec vs implementation**: If RFC researcher found a MUST requirement and vendor docs show the feature is optional/configurable, that's a HIGH priority test
3. **Default-insecure patterns**: If vendor hardening guide says "disable X in production" and architecture researcher confirms X is enabled by default, that's MEDIUM-HIGH priority
4. **Novel attack surface**: If only one researcher flagged something but with a credible source (CVE, official advisory), it's MEDIUM priority and worth testing
5. **Gaps in knowledge**: If a research lane returned nothing, note what we DON'T know — this is as important as what we do know

**Do NOT:**
- Fabricate findings that no researcher returned
- Include URLs without verification
- Rate everything as high priority — force-rank and justify
- Produce a literature review — every finding must end with "test this specific thing"

### Step 5: URL Verification

Before finalizing the briefing, verify all source URLs:

```bash
# For each URL in the briefing:
curl -s -o /dev/null -w "%{http_code}" -L "URL"
# Must return 200
```

If a URL fails verification:
- Remove it from the briefing
- Keep the finding if supported by other evidence
- Mark findings supported only by unverified URLs as LOW confidence

### Step 6: Write Technical Briefing

Write the synthesized briefing to:
```bash
mkdir -p ${user_config.workspace}/research
```

**File:** `${user_config.workspace}/research/tech-briefing-{technology-slug}.md`

Example: `${user_config.workspace}/research/tech-briefing-fusionauth.md`

The briefing follows the Technical Briefing format defined in SKILL.md.

### Step 7: Output Summary

Return a compact summary to the caller (director or intelligence-analyst):

```markdown
## Deep Research Complete: [Technology] [Version]

**Briefing location:** ${user_config.workspace}/research/tech-briefing-{slug}.md

### High-Priority Attack Surface
1. [Vector] — [1-sentence description]
2. [Vector] — [1-sentence description]
3. [Vector] — [1-sentence description]

### Known CVEs (if any)
- [CVE-XXXX-YYYY]: [brief] — PoC: [yes/no] — Patched: [version]

### Recommended Specialists
- [specialist-agent]: [what to test]
- [specialist-agent]: [what to test]

### Research Gaps
- [What we couldn't find / need manual verification]

### Research Confidence: [High / Medium / Low]
```

## Timing

- Query generation: ~5 seconds
- Parallel research: ~30-90 seconds (5 agents)
- Synthesis: ~15-30 seconds
- URL verification: ~10-20 seconds

**Total: ~60-120 seconds**

## Done

Technical briefing produced and written to disk. The director should include it in all specialist briefs targeting this technology. High-priority attack vectors should be dispatched immediately.
