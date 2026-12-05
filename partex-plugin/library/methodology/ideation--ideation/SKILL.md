---
name: Ideation
description: Divergent ideation via Verbalized Sampling + extended thinking (1.6-2.1x diversity). USE WHEN be creative, deep thinking, brainstorm, divergent ideas, creative solutions, maximum creativity, branching exploration, option fan-out, domain specific creativity, technical creativity, standard creativity.
---

## 🚨 MANDATORY: Voice Notification (REQUIRED BEFORE ANY ACTION)

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

**You MUST send this notification BEFORE doing anything else when this skill is invoked.**

1. **Send voice notification**:
   ```bash
   curl -s -X POST http://localhost:8888/notify \
     -H "Content-Type: application/json" \
     -d '{"message": "Running the WORKFLOWNAME workflow in the Ideation skill to ACTION"}' \
     > /dev/null 2>&1 &
   ```

2. **Output text notification**:
   ```
   Running the **WorkflowName** workflow in the **Ideation** skill to ACTION...
   ```

**Not optional. Execute curl command immediately upon skill invocation.**

# Ideation Skill

Enhance AI creativity using deep thinking + Verbalized Sampling. Combines research-backed techniques (Zhang et al., 2024) for 1.6-2.1x diversity increase and extended thinking for quality.

---


## Workflow Routing

Route to appropriate workflow based on request.

**When executing workflow, output this notification:**
```
Running the **WorkflowName** workflow in the **Ideation** skill to ACTION...
```

| Workflow | Triggers | Description |
|----------|----------|-------------|
| `Workflows/StandardDivergence.md` | "be creative", "think creatively", default creative tasks | Standard deep thinking + VS for quality creative work |
| `Workflows/MaxDivergence.md` | "maximum creativity", "most creative", "radically different" | Push boundaries, avoid all cliches, unconventional |
| `Workflows/OptionFanout.md` | "brainstorm", "ideas for", "solve this problem" | Problem-solving and innovation focus |
| `Workflows/BranchingExploration.md` | "complex problem", "multi-factor", "explore paths" | Branching exploration for complex challenges |
| `Workflows/DomainTailored.md` | "artistic", "business innovation", domain-specific | Domain-tailored creativity templates |
| `Workflows/TechnicalDivergence.md` | "technical creativity", "algorithm", "architecture" | Engineering creativity via extended thinking |

---

## Quick Reference

**Core technique:** Generate 5 diverse options (p<0.10 each) internally, output single best response.

**Default approach:** For most creative requests, apply StandardDivergence workflow.

**For artistic/narrative creativity:** Apply workflow directly (no delegation needed).

**For technical creativity:** Use TechnicalDivergence workflow.

---

## Resource Index

| Resource | Description |
|----------|-------------|
| `EvidenceBase.md` | Research backing, why it works, activation triggers |
| `Tenets.md` | Core philosophy and best practices |
| `Scaffolds.md` | Quick reference templates for all modes |
| `Illustrations.md` | Practical examples with expected outputs |
| `Assets/narrative-template.md` | Creative writing specific template |
| `Assets/option-fanout-template.md` | Brainstorming template |

---

## Integration with Other Skills

**Works well with:**
- **PentestCouncil** - Fan out divergent attack vectors when a hunt plateaus
- **Fundamentals** - Challenge the assumptions behind a generated idea before committing
- **Empirical** - Turn the strongest divergent idea into a testable hypothesis
- **critical-thinking** - Stress-test a creative approach against the application model

---

## Examples

**Example 1: Creative blog angle**
```
User: "think outside the box for this AI ethics post"
-> Applies StandardDivergence workflow
-> Generates 5 diverse angles internally (p<0.10 each)
-> Returns most innovative framing approach
```

**Example 2: Product naming brainstorm**
```
User: "be creative - need names for this security tool"
-> Applies MaxDivergence workflow
-> Explores unusual metaphors, domains, wordplay
-> Presents best option with reasoning
```

**Example 3: Technical creativity**
```
User: "deep thinking this architecture problem"
-> Invokes TechnicalDivergence workflow
-> Uses extended thinking for mathematical/algorithmic creativity
-> Returns novel technical solution
```

---

**Research-backed creative enhancement: 1.6-2.1x diversity, 25.7% quality improvement.**
