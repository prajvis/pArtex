# Campaign Lifecycle

End-to-end structure for bug bounty campaign. Each phase has defined inputs, outputs, decision points.

---

## Phase 1: Initialization

**Time:** 5% of total | **Input:** Program URL or scope doc | **Output:** hunt-ledger initialized (program details + `## Target Dossiers` index)

1. Read program page — scope, rules of engagement, bounty table, focus areas, out-of-scope, response SLAs
2. Research program — disclosed reports on HackerOne/Bugcrowd: what's been found, accepted severities, triage patterns
3. Create hunt-ledger — initialize with program details
4. Set campaign parameters: time budget, target bounty, focus areas (informed by bounty table + program history)

**Skip if:** scope extremely narrow, bounty below market rate, response times > 30 days, overly restrictive RoE

---

## Phase 2: Surface Mapping

**Time:** 15-20% | **Input:** Initialized ledger | **Output:** per-cluster Target Dossiers `dossiers/<cluster-slug>/dossier.md` §1–§5 (surface overview) + ledger `## Target Dossiers` index

**Passive recon:**
- Cert transparency (crt.sh) — subdomain discovery
- DNS datasets (SecurityTrails, RapidDNS) — historical records
- Web archives (Wayback Machine) — old endpoints + params
- GitHub/GitLab search — code, configs, API keys
- Shodan/Censys — exposed services

**Active recon (if permitted):**
- Subdomain brute-force (target-specific wordlist)
- Port scanning (top 1000 ports min)
- Content discovery (directory brute-force)
- Vhost discovery on shared IPs

**Tech fingerprinting:**
- HTTP headers (Server, X-Powered-By, X-Framework)
- JS framework detection from bundle analysis
- API tech (REST / GraphQL / gRPC / SOAP)
- WAF detection (Cloudflare, Akamai, AWS WAF behavioral signatures)
- CMS detection (WordPress, Drupal, Joomla from path patterns)

**Attack surface catalog:**
- Auth flows (login, registration, password reset, OAuth, SSO)
- File handling (upload, download, export, import)
- Payment + transaction features
- Admin/management interfaces
- API endpoints (from docs, JS source, traffic analysis)
- Third-party integrations (webhooks, callbacks, OAuth providers)

**Move to Phase 3 when:** ≥80% assets inventoried, tech stack identified, auth flows mapped, OR time exhausted

---

## Phase 3: EV-Cluster Ranking

**Time:** 5% | **Input:** Per-cluster Target Dossiers | **Output:** Ranked EV-clusters in `state/intel-ranking.json`, top cluster locked

1. Score each cluster via `target-prioritization.md`
2. Rank EV-clusters by composite score
3. Record the ranking in `state/intel-ranking.json` (the director owns it)
4. Lock the top-ranked cluster; queue the rest as `## Pending Dispatches` in the ledger

**Plan valid when:** every in-scope cluster has a score + rank; the top cluster is locked; the director drives it end-to-end before collapsing to the next

---

## Phase 4: Locked-Cluster Testing

**Time:** 60-70% | **Input:** Locked top-ranked cluster | **Output:** Findings (`findings/<state>/FINDING-*.md`), coverage rows (`coverage_matrix.py`), lessons (`lessons/<category>/`), ledger chronology

The director drives the locked cluster end-to-end (Phase 0–7), dispatching specialists by vuln-class priority. Per (host, vuln class) pair:
1. Dispatch specialist skill with dossier + ledger context
2. Record coverage in `coverage_matrix.py`; evidence in `findings/<state>/`; blocked/FP/WAF in `lessons/<category>/`
3. Check findings for chain potential with existing
4. When the class tiers are exhausted, collapse to the next-ranked cluster

**Vuln-class ordering within the locked cluster:**
- **Tier 1**: high-value classes — auth, access-control, injection, file-handling (~60% of findings)
- **Tier 2**: business-logic, client-side, caching, API-specific (~30% of findings)
- **Tier 3**: chains, supply-chain, infra, re-testing blocked-path lessons (~10% but potentially highest severity)

**Go deeper when:** finding confirmed + chain potential exists; cluster shows weak controls across multiple types; tech stack has untested known patterns

**Pivot away when:** 3 consecutive "Not Vulnerable"; WAF blocking all payloads; minimal attack surface — collapse to the next-ranked cluster

---

## Phase 5: Escalation

**Time:** 10-15% | **Input:** All findings (`findings/<state>/`) + lessons (`lessons/<category>/`) | **Output:** Chained findings, escalated severity

1. Chain analysis — every finding pair via exploit-chaining skill
2. Impact amplification — for P3/P4, determine if additional exploitation demonstrates P2/P1
3. Data exfiltration — for injection findings, extract actual sensitive data
4. Cross-target chains — findings on different targets combinable?
5. Blocked-path revisit — new findings may unblock techniques recorded in `lessons/<category>/` (e.g., subdomain XSS + CSRF same-site)

---

## Phase 6: Reporting

**Time:** 5% | **Input:** Finalized findings with PoCs | **Output:** Submitted reports, updated ledger

Per report:
- **Title**: end-to-end impact statement (not technique name)
- **Summary**: what attacker achieves + business impact
- **Steps**: numbered, with Caido request/response evidence
- **Impact**: specific data accessed, actions performed, accounts compromised
- **Severity**: justified by demonstrated impact, not theoretical

Record in ledger: finding ID, submission date, platform report ID. Post-submission: respond to triage promptly; evaluate chain potential before accepting "Informational" downgrade.

---

## Completion Criteria

Complete when any:
1. Time budget exhausted
2. Target bounty achieved (confirmed payouts ≥ campaign target)
3. Diminishing returns — last two sessions produced no new findings
4. Full coverage — all clusters tested, no untested hypotheses
5. Program closure or scope change
