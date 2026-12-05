# Quick Lookup Workflow

Fast single-agent research for a targeted question about a technology. Use when you need a specific answer, not a full briefing.

## Voice Notification

```bash
curl -s -X POST http://localhost:8888/notify \
  -H "Content-Type: application/json" \
  -d '{"message": "Running the QuickLookup workflow in the deep-research skill to answer a specific technology question"}' \
  > /dev/null 2>&1 &
```

Running the **QuickLookup** workflow in the **deep-research** skill to answer a specific question...

## Prerequisites

- Specific question about a technology (e.g., "What are FusionAuth's default admin endpoints?", "Does GraphQL Yoga support batched queries?")
- Technology name and version (if known)

## When to Use

- Specialist needs one piece of information to proceed
- Director needs to decide whether to dispatch a specialist
- Intelligence-analyst needs to understand a specific behavior observed in traffic
- A full Investigate workflow would be overkill for the question

## Execution

### Step 1: Launch Single Researcher

Dispatch one Agent targeting the most appropriate source for the question:

| Question Type | Agent Focus |
|--------------|-------------|
| "Is there a CVE for X?" | Exploit Intelligence |
| "What does the spec say about X?" | RFC & Specification |
| "What are the default endpoints?" | Vendor Documentation |
| "Has anyone found X before?" | Prior Disclosures |
| "How does X work internally?" | Architecture & Internals |

**Agent prompt:**
```
You are a security researcher answering a specific question about [TECHNOLOGY] [VERSION].

Question: [SPECIFIC QUESTION]

Search for the answer. Be precise — return:
1. The direct answer with evidence
2. The source URL
3. Security implications (if any)
4. What to test based on this answer

Keep it concise. 100-200 words max.
```

### Step 2: Verify and Return

1. Verify any URLs returned
2. Return the answer directly — no briefing document needed for quick lookups
3. If the answer reveals significant attack surface, recommend escalating to the full Investigate workflow

```markdown
## Quick Lookup: [Question]

**Answer:** [Direct answer]
**Source:** [Verified URL]
**Security implication:** [What this means for the hunt]
**Test:** [What to do with this information]

**Escalate to full Investigate?** [Yes — significant unfamiliar surface / No — question answered]
```

## Timing

- Total: ~15-30 seconds

## Done

Question answered. If the answer reveals deeper complexity, recommend the full Investigate workflow.
