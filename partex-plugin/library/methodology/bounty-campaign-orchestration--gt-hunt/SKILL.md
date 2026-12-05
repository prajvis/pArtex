---
name: gt-hunt
description: "Orchestrate multi-session bug bounty campaigns init → reporting. Lifecycle, target prioritization, specialist dispatch (hunt-director), persistence (hunt-manager). Use when starting bounty campaign, multi-target testing, cross-session state."
tags: [worker]
---

# Orchestrated Bug Bounty — Campaign Coordination

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

Skill manages end-to-end lifecycle of bug bounty campaign. Coordinates target selection, per-cluster testing, finding aggregation, cross-session persistence. Defers phase/dispatch orchestration to the hunt-director and state persistence to the hunt-manager — this skill is campaign-lifecycle + prioritization guidance, not a second source of truth for the phase model.

---

## Record Topology — one fact, one home

Don't pile everything into the ledger. Each fact has one home; stores link by join key (Finding ID, host, dossier path). Canonical spec: `.claude/agents/hunt-director/docs/state-management-templates.md` (`## Record Topology`) + `target-dossier-template.md`.

| Fact | Home |
|---|---|
| Engagement chronology, verdicts, `## Target Dossiers` index | Hunt ledger (`${user_config.workspace}/hunt-ledger.md`, via hunt-manager) |
| Attack surface — subdomains, ports, tech, routes, params, secrets, assets | per-cluster Target Dossier `dossiers/<cluster-slug>/dossier.md` §1–§5 (slug via `scripts/lib/target_path.py`) |
| Coverage — what's been tested (endpoint × vuln-class × auth-context) | `coverage_matrix.py` (`state/coverage/<host>/coverage-matrix.jsonl`) + per-host `endpoint_inventory.py` |
| Finding evidence / PoC | `findings/<state>/FINDING-*.md` (ledger + dossier §6 carry Finding-ID + one-line status only) |
| Blocked / FP / WAF lessons | `lessons/<category>/` |
| Target ranking / dispatch queue | director ranks EV-clusters into `state/intel-ranking.json`; pending work = ledger `## Pending Dispatches` |

The ledger has NO Asset Inventory, NO Tested Endpoints, NO Coverage Map, and NO Next Steps section.

---

## Reconnaissance & Detection

### Campaign Initialization Checks

Before starting campaign, gather and validate:

1. **Program scope** — Download and parse bug bounty program page for in-scope assets, out-of-scope exclusions, rules of engagement
2. **Bounty table** — Map severity levels to payout ranges; drives all prioritization decisions
3. **Program activity** — Check for recently disclosed reports (public disclosures indicate what has been found and what program values)
4. **Existing ledger** — Check for hunt-manager from prior campaign on same target
5. **Tool readiness** — Verify Caido running and configured for target scope

### Surface Mapping Signals

| Signal | What It Indicates | Priority |
|---|---|---|
| Large subdomain count (50+) | Broad attack surface, likely inconsistent security controls | High — wide surface favors automated recon |
| Custom web app (not WordPress/Shopify) | More likely to have unique vulns | High — custom code has custom bugs |
| API documentation publicly available (Swagger/OpenAPI) | Well-defined attack surface for injection and auth testing | High — APIs are where money is |
| Mobile app with API backend | API often less hardened than web frontend | High — mobile APIs frequently lack controls |
| Legacy tech detected (jQuery, PHP 5.x, ASP.NET WebForms) | Higher probability of known vuln classes | Medium — legacy often means easier wins |
| Heavy WAF protection (Cloudflare Pro, Akamai) | Harder exploit, payloads need encoding/bypass | Medium — adjust testing strategy |
| Recent program launch (< 6 months) | Less picked over by other researchers | High — fresh programs yield more findings |
| Mature program (3+ years) | Low-hanging fruit likely found, need advanced techniques | Low — focus on chain attacks and logic bugs |

---

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|---|---|---|
| New campaign, no prior state | Init campaign: scope, bounty table, recon | [references/campaign-lifecycle.md](references/campaign-lifecycle.md) |
| Existing ledger found from prior campaign | Resume from ledger state, check for scope changes | [references/session-handoff-protocol.md](references/session-handoff-protocol.md) |
| Multiple targets in scope, need prioritization | Rank EV-clusters using prioritization model | [references/target-prioritization.md](references/target-prioritization.md) |
| Surface mapping complete, ready for testing | Lock top-ranked EV-cluster; dispatch specialists by vuln-class priority | [references/campaign-lifecycle.md](references/campaign-lifecycle.md) |
| Multiple low-severity findings, no high-severity | Analyze findings for exploit chain potential | [references/campaign-lifecycle.md](references/campaign-lifecycle.md) |
| Session ending, work incomplete | Execute session handoff protocol | [references/session-handoff-protocol.md](references/session-handoff-protocol.md) |
| All targets tested, diminishing returns | Evaluate campaign completion criteria | [references/campaign-lifecycle.md](references/campaign-lifecycle.md) |

---

## Methodology

### Step 1: Campaign Initialization

1. Create or locate hunt-manager for this target (use hunt-manager skill)
2. Record program scope, bounty table, rules of engagement in ledger
3. Define campaign objectives: target bounty amount, time budget, vuln class focus
4. Allocate time budget across phases:
   - Recon and surface mapping: 15-20%
   - EV-cluster ranking and lock: 5%
   - Locked-cluster testing (Phase 0–7): 60-70%
   - Escalation and chain analysis: 10-15%
   - Reporting: 5%

### Step 2: Surface Mapping

1. **Subdomain enum** — Passive sources (cert transparency, DNS datasets, web archives) and active brute-force if rules permit
2. **Port scanning** — Identify non-standard services on discovered hosts (if allowed by program rules)
3. **Tech fingerprinting** — Identify frameworks, languages, CDNs, WAFs on each discovered host
4. **Content discovery** — Directory brute-force on primary targets for hidden endpoints, admin panels, API paths
5. **JS analysis** — Collect JS bundles from web targets for source analysis (use sec-analyze skill for DOM XSS)
6. Record all discovered assets in the target dossier §1–§5 (`dossiers/<cluster-slug>/dossier.md`; slug via `scripts/lib/target_path.py`) — not the ledger

### Step 3: EV-Cluster Ranking

Score each cluster using the prioritization model (see [references/target-prioritization.md](references/target-prioritization.md)):

1. Calculate tech risk score for each cluster
2. Calculate functionality risk score based on features (auth, payments, file handling, admin panels)
3. Calculate exposure score (public endpoints score higher than authenticated-only)
4. Calculate bounty alignment score (what program pays most for)
5. Rank EV-clusters by composite score
6. Record the ranking in `state/intel-ranking.json` and lock the top cluster; queue the rest as `## Pending Dispatches` in the ledger (the director owns ranking + lock)

### Step 4: Locked-Cluster Testing

The director locks the top-ranked EV-cluster and drives it end-to-end (Phase 0–7). Within the locked cluster, dispatch specialist skills by vuln-class priority — high-value classes first, then broaden. Phase/dispatch orchestration is the hunt-director's; defer to it.

**Tier 1 — high-value classes first:**

1. Test auth endpoints: default creds, brute force, token weaknesses
2. Test access control: IDOR on API endpoints, horizontal and vertical privilege escalation
3. Test injection: SQL injection on search/filter/sort params, command injection on diagnostic features
4. Test file handling: upload bypass, path traversal on download/export features

**Tier 2 — business logic and client-side:**

5. Test business logic: payment manipulation, feature limit bypass, race conditions on transactions
6. Test client-side: DOM XSS (dispatch sec-analyze), postMessage vulns, CORS misconfig
7. Test caching and proxies: cache deception, cache poisoning, request smuggling
8. Test GraphQL / API-specific: introspection, batching attacks, nested query DoS, authz on mutations

**Tier 3 — chains and advanced:**

9. Chain analysis: review all findings (`findings/<state>/`) and lessons (`lessons/<category>/`) for chain potential (dispatch exploit-chaining)
10. Supply chain: check JS bundles for internal package names, test for dependency confusion
11. Infrastructure: test for cloud misconfigs (S3, Firebase), subdomain takeover
12. Revisit blocked-path lessons with new techniques discovered during earlier tiers

When the locked cluster is exhausted, the director collapses to the next-ranked cluster in `state/intel-ranking.json`.

### Step 5: Finding Escalation

For each confirmed finding:

1. Run through bug-triage-methodology for severity classification
2. Check if can be chained with other findings for higher impact
3. If chainable, attempt chain and document combined impact
4. Write PoC with step-by-step reproduction and Caido evidence

### Step 6: Reporting

For each finding to be reported:

1. Write report following program's preferred format
2. Title: describe end-to-end impact (not technique)
3. Include: executive summary, step-by-step reproduction, Caido request/response evidence, impact statement
4. For chained findings: include chain diagram and explain why combined severity exceeds individual severities
5. Submit and record submission in ledger

### Step 7: Campaign Review

At end of campaign:

1. Calculate ROI: total bounty earned vs time invested
2. Identify which testing phases yielded findings and which did not
3. Record lessons learned in session log
4. Archive ledger

---

## Technique Reference Index

### Campaign Management

| Reference | Description |
|---|---|
| [references/campaign-lifecycle.md](references/campaign-lifecycle.md) | End-to-end campaign phases, time budgeting, decision points |

### Target Selection

| Reference | Description |
|---|---|
| [references/target-prioritization.md](references/target-prioritization.md) | Scoring model for ranking targets by expected bounty value |

### Session Persistence

| Reference | Description |
|---|---|
| [references/session-handoff-protocol.md](references/session-handoff-protocol.md) | Protocol for saving and resuming state across sessions |

---

## Rules

1. **Ledger before testing.** Every campaign must have active hunt-manager before any testing begins. No ledger, no testing.
2. **Prioritize by bounty ROI.** Time finite. Always work on target and technique combination with highest expected payout per hour of effort.
3. **Dispatch specialists.** Don't perform deep vuln-class testing directly. Dispatch appropriate specialist skill (sql-injection, xss-injection, etc.) with full context from ledger.
4. **Record everything — in its home.** One fact, one home: surface → dossier §1–§5, coverage → `coverage_matrix.py`, evidence → `findings/<state>/FINDING-*.md`, blocked/FP/WAF → `lessons/<category>/`, chronology + verdicts → ledger. If it's not in its store, it didn't happen.
5. **Chain before reporting.** Before submitting any P3 or P4 finding, check if can be chained to higher severity. 15-minute chain analysis can multiply payout.
6. **Respect time budgets.** If phase consuming more than allocated time without results, pivot. Don't grind.
7. **End sessions cleanly.** Always execute session handoff protocol before ending. Next session's effectiveness depends on quality of handoff.

---

> **Adapt to context.** Vuln-class tier ordering, time budgets, prioritisation model are preferred defaults, not rigid checklist. If campaign-specific signal — program disclosures, recent payouts, scope changes, observed surface — argues for different sequence (e.g. skip Tier 1 because program mature and only chained logic bugs pay), use that judgement. Hard rules above (ledger, dispatch specialists, record everything, chain before reporting) stand regardless. Everything else is guidance to deviate from when target context demands it.
