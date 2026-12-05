# Session Handoff Protocol

How to save and resume campaign state across testing sessions.

---

## Before Ending Session

Execute in order. Skipping any step degrades next session.

### 1. Persist to Each Store

One fact, one home — update the store that owns each fact, not the ledger:

- **Coverage** (`coverage_matrix.py`, `state/coverage/<host>/`): every endpoint × vuln-class × auth-context tested, including negatives ("tested for XSS, not vulnerable — output HTML-encoded")
- **Findings** (`findings/<state>/FINDING-*.md`): all confirmed vulns with FINDING-NNN IDs, severity, status, evidence; the ledger + dossier §6 carry Finding-ID + one-line status only
- **Blocked / FP / WAF lessons** (`lessons/<category>/`): blocked techniques with specific mechanism + retry condition
- **Attack surface** (Target Dossier §1–§5, `dossiers/<cluster-slug>/dossier.md`): new assets discovered
- **Ledger** (via hunt-manager): dispatches, verdicts, chains, session log, `## Target Dossiers` index

### 2. Record Open Hypotheses

Every untested idea into the ledger's `## Pending Dispatches` (queued work); cluster-specific leads also land in the dossier's §6 Hunt Leads. Each must include:
- Specific target + endpoint
- Technique to apply
- Why worth testing (indicator)
- Estimated effort
- Priority tag: `[HIGH]`, `[MEDIUM]`, `[LOW]`

Good: `[HIGH] Test /api/v2/orders for race condition — balance deduction and order creation appear non-atomic based on two separate API calls in JS source. P1 if confirmed. Estimated: 1 hour.`

Bad: `Test more endpoints for bugs.`

### 3. Note Rate Limit Cooldowns

- Record rate-limited endpoints/IPs
- Note trigger time
- Estimate cooldown expiry
- Record in `lessons/<category>/` with a time-based retry condition

### 4. Save Tool State

| Tool | State to Record | Location |
|---|---|---|
| Caido | Project name, active filters, replay tabs with pending tests | Session log |
| Nuclei | Scan results file path, templates used, targets completed | Session log |
| JXScout | Output directory, targets scanned | Session log |
| Browser | Authenticated sessions, cookie expiry | Session log |
| Custom scripts | Script path, last run params, output location | Session log |

### 5. Write Session Summary

```markdown
### Session N — YYYY-MM-DD

**Duration**: X hours
**Focus**: [primary objective]

**Tests Performed**:
- [endpoint] — [technique] — [result]

**Findings**:
- FINDING-NNN: [brief description]

**Lessons captured** (`lessons/<category>/`):
- [what blocked and why]

**Tool State**:
- Caido project: [name], [N] requests captured
- Auth tokens: [which accounts], expire [when]

**Next Session Priority**:
1. [top priority action]
2. [second priority action]
```

### 6. Save Ledger

Write updated ledger to disk. If version controlled, commit with session-describing message.

---

## On Resuming Session

### 1. Read State

Read each store (linked by Finding ID, host, dossier path):
- **Scope** — ledger: in/out of scope
- **Target Dossiers** — ledger `## Target Dossiers` index → per-cluster `dossiers/<cluster-slug>/dossier.md` (surface §1–§5, Hunt Leads §6)
- **Coverage** — `coverage_matrix.py` (`state/coverage/<host>/`): what tested with which class/auth-context (build "done" set)
- **Findings** — `findings/<state>/FINDING-*.md`: confirmed vulns (avoid re-testing; look for chains)
- **Lessons** — `lessons/<category>/`: blocked/FP/WAF to avoid (unless retry conditions met)
- **Pending Dispatches** — ledger: prioritized work queue; `state/intel-ranking.json`: cluster ranking + which is locked
- **Last session log** — ledger: what happened, what promised for this session

### 2. Check Scope Changes

Compare current scope vs ledger program details:
- Assets added → new cluster/dossier + HIGH-priority `## Pending Dispatches` for initial testing
- Assets removed → mark affected findings + coverage rows "Out of Scope"
- Bounty table changed → re-rank EV-clusters (`state/intel-ranking.json`)

### 3. Review Findings for New Chain Opportunities

Re-read all findings. New chain patterns apparent → `## Pending Dispatches` with HIGH priority.

### 4. Verify Authentication State

- Expired tokens → re-authenticate before testing
- Locked accounts → create new test accounts
- Record auth state in session log

### 5. Pick Highest-Priority Action

Top item from the ledger's `## Pending Dispatches` (locked cluster first). If unavailable tools → move to next, record why deferred.

---

## Anti-Patterns

- **Starting fresh recon each session** — trust the Target Dossiers (§1–§5); re-run only if last session > 2 weeks ago
- **Not recording negative results** — record EVERY test in `coverage_matrix.py` including "Not Vulnerable"
- **Losing valid auth tokens** — record token details + expiry in session log; verify validity before tests
- **Vague dispatches** — every queued dispatch needs: target, endpoint, technique, hypothesis, estimated effort
- **Skipping scope check** — verify scope vs program page at start of every session
- **Abandoning chain analysis** — before submitting P3 or below, spend 15 min reviewing all findings for complementary primitives

---

## Session Handoff Checklist

```
[ ] All tests recorded in `coverage_matrix.py` (including negatives)
[ ] All findings written to `findings/<state>/` with IDs, severity, evidence
[ ] All blocked/FP/WAF lessons in `lessons/<category>/` with retry conditions
[ ] New assets in the Target Dossier (§1–§5)
[ ] `## Pending Dispatches` updated and re-prioritized
[ ] Session log entry completed
[ ] Tool state documented (Caido project, auth tokens, script outputs)
[ ] Ledger saved to disk
```
