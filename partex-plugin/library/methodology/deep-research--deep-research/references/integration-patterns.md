# Integration Patterns

How deep-research technical briefing feeds into OpenHunt intelligence flow.

## Pattern 1: Director-Triggered Research (Primary)

Most common deployment. Director identifies unfamiliar technology via tech-fingerprint and dispatches deep-research before sending specialists.

```
Phase 1b: tech-fingerprint returns "FusionAuth v1.47 detected on auth.target.com"
          ↓
Phase 1c: Director dispatches deep-research:
          Agent(subagent_type: "general-purpose",
                prompt: "Load ${CLAUDE_PLUGIN_ROOT}/skills/deep-research/SKILL.md and run the
                         Investigate workflow for FusionAuth v1.47. Context: detected 
                         on auth.target.com via Server header and /api/system-configuration 
                         path. Write briefing to ${user_config.workspace}/research/tech-briefing-fusionauth.md",
                run_in_background: true)
          ↓
          [Director continues with other Phase 1c tasks while research runs]
          ↓
Phase 2:  When research completes, director reads the briefing file
          ↓
Phase 3:  Director extracts from briefing:
          • "Architecture Overview" → Technology context in specialist brief
          • "Known Vulnerability History" → CVE table in specialist brief  
          • "Technology-Specific Attack Surface" → DISPATCH hypotheses
          • "Default-Insecure Configurations" → Known Non-Findings enrichment
          • "Integration Notes" → Specialist skill and parameter guidance
          ↓
Phase 4:  Specialist dispatched with technology-enriched brief
```

### Director Brief Enhancement

When including briefing context in specialist briefs:

1. **Technology context field**: Include architecture overview and key endpoints
2. **Application Model section**: Include briefing's architecture and trust boundary analysis
3. **Known Non-Findings section**: Include default-insecure configurations that are INTENDED behavior
4. **Hypothesis section**: Include technology-specific attack vectors from briefing
5. **Constraints section**: Note any technology-specific testing restrictions

**Token budget**: Extract only relevant sections — do NOT paste entire briefing into specialist briefs. Full briefing may be 2000-3000 tokens. Specialist only needs 300-500 tokens of technology context.

## Pattern 2: Intelligence-Analyst Sub-Pass

Intelligence-analyst encounters unfamiliar technology during Pass 1-3 traffic analysis and needs context to produce meaningful hypotheses in Pass 4.

```
Pass 1:   Surface Map reveals "Server: FusionAuth" and unfamiliar API patterns
Pass 2:   Headers show JWT with custom claims, non-standard auth flow
Pass 3:   Response bodies contain FusionAuth-specific JSON structures
          ↓
Pass 4:   Analyst loads deep-research skill
          Dispatches QuickLookup for targeted questions:
          • "What are FusionAuth's default admin API endpoints?"
          • "Does FusionAuth validate OAuth state parameter by default?"
          OR
          Dispatches full Investigate workflow (background) and proceeds with
          Pass 4a-f using available context. Integrates briefing when it returns.
          ↓
Pass 5:   DISPATCH hypotheses include technology-specific vectors
          Source tag: RESEARCH
```

### When Analyst Should Invoke Deep Research

| Signal in Traffic | Action |
|------------------|--------|
| Unrecognized `Server` header value | Full Investigate |
| Unfamiliar authentication flow | Full Investigate |
| Technology-specific API patterns | Full Investigate |
| Known technology but unfamiliar version features | QuickLookup |
| Specific question about observed behavior | QuickLookup |

### Token Budget Impact

Deep-research runs as background dispatch and does NOT consume intelligence-analyst's token budget. Analyst should:

1. Dispatch research in background: `run_in_background: true`
2. Continue with Pass 4a-h using available context
3. Read briefing file when it appears on disk
4. Integrate findings into final Pass 5 output

## Pattern 3: Specialist-Requested Research

Specialist returns `NEEDS_MORE_INFO` because they lack architectural understanding of target technology.

```
Phase 5:  Specialist returns: "NEEDS_MORE_INFO — I don't understand FusionAuth's
          tenant isolation model."
          ↓
          Director dispatches deep-research QuickLookup:
          "What is FusionAuth's tenant isolation model?"
          ↓
Phase 4:  Specialist re-dispatched with enriched brief
```

## Output File Convention

All briefings written to `${user_config.workspace}/research/`:

| File | Content |
|------|---------|
| `tech-briefing-{slug}.md` | Full technical briefing for technology |
| `quick-lookup-{slug}-{timestamp}.md` | Quick lookup answer (optional, only if complex) |

**Slug format**: lowercase, hyphens for spaces, strip version: `fusionauth`, `graphql-yoga`, `salesforce-aura`, `react-markdown`

**Persistence**: Briefings persist across director sessions. Check for existing briefings before dispatching new research:

```bash
ls ${user_config.workspace}/research/tech-briefing-*.md
```

If briefing exists and is recent (check file timestamp), skip research. Stale = >7 days for fast-moving projects, >30 days for stable software.
