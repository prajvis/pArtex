---
name: vulnerability-rating
description: "Severity classification using Bugcrowd VRT baseline. P1-P5, decision algorithm, anti-inflation, context-based adjustment. Single source of truth — all agents/specialists/skills defer here. Use when classifying, validating, reporting severity."
---

# Vulnerability Rating — Severity Classification Authority

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

Single source of truth for vulnerability severity classification across all OpenHunt agents, specialists, skills. Every finding severity assignment MUST follow process defined here.

Bugcrowd Vulnerability Rating Taxonomy (VRT) is universal baseline regardless of which bug bounty platform (Bugcrowd, HackerOne, Intigriti, YesWeHack, VDP) finding is submitted to.

---

## Why This Exists

AI agents systematically over-state vulnerability severity. Common failure modes:

- **Inflation by class name**: Rating finding P1 because "SQL Injection always Critical" — ignoring that error-based SQLi with no data extraction differs from union-based extraction of user table
- **Inflation by speculation**: "Attacker could chain this with..." to justify upgrading P4 to P2
- **Inflation by missing controls**: Rating absent security headers as P3 because "XSS would be easier" — without finding actual XSS
- **Confusion of dispatch priority with severity**: Director dispatching finding as "Wave 1" doesn't make it P1
- **CVSS conflation**: Rating CVE as P1 solely because CVSS >= 9.0, without confirming exploitability in target

This skill eliminates these via **structured, evidence-based severity assignment**.

---

## Priority Definitions

| Priority | Label | Definition | Impact Threshold |
|---|---|---|---|
| **P1** | Critical | Direct, immediate compromise of confidentiality, integrity, or availability. No/minimal user interaction. Affects sensitive data or critical systems at scale. | Full data breach, RCE, auth bypass, ATO at scale, unauthorized fund transfer |
| **P2** | High | Significant compromise with minimal prerequisites. Targets high-value functions or achieves broad impact with limited user interaction. | Stored XSS to any user, app-wide CSRF, SSRF internal high impact, OAuth ATO, 2FA bypass |
| **P3** | Medium | Real security impact with constraints — limited scope, specific conditions required, or non-critical functions affected. Demonstrable but bounded. | Reflected XSS (non-self), IDOR view sensitive (iterable), subdomain takeover, session fixation (remote) |
| **P4** | Low | Valid security weakness with limited real-world exploitation potential. Complex preconditions, low-sensitivity data, or narrow scope. | IDOR (GUID/UUID), clickjacking on sensitive action, open redirect (GET), basic SSTI, username enumeration |
| **P5** | Informational | Configuration weakness or theoretical issue. No demonstrated exploitation. Not reportable standalone. | Missing security headers, self-XSS, banner disclosure, CSRF on logout, CSV injection |

See [VRT Overview]({baseDir}/references/vrt-overview.md) for detailed definitions with platform mapping.

---

## The Severity Decision Algorithm

Every severity classification MUST follow these six steps in order. No step skipped.

### Step 0 — Intended Functionality Gate (Mass Assignment Only)

Before classifying writable field as mass assignment, verify field not exposed in app UI:

1. **Search HTTP History** for browser-initiated requests to same endpoint:
   - HTTPQL: `req.path.eq:"<endpoint>" AND req.raw.cont:"Sec-Fetch-Site: same-origin"`
   - Also check app-specific path headers (e.g., `X-*-Path`, `Referer`) identifying originating UI page
   - Check if any browser request body contains field name
2. **Search JS bundles** for field name:
   - HTTPQL: `req.path.cont:".js" AND resp.raw.cont:"<field_name>"`
   - Look for form definitions, profile update calls, API payload construction including field
3. **Verdict:**
   - If field IS sent by browser-initiated requests or defined in JS form code → **NOT VULNERABLE** (intended functionality). STOP. Don't proceed to Step 1.
   - If field NOT found in any UI flow → proceed to Step 1.

**Evidence required:** When stopping at Step 0, cite Caido Request ID of browser-initiated request or JS bundle filename and line containing field reference.

**Why matters:** SPAs commonly use single API endpoint (e.g., PUT /api/profile) across multiple UI pages. Field sent during onboarding may not appear on settings page, but still intended functionality. Check ALL pages that call endpoint, not one tested from.

### Step 1: IDENTIFY Vulnerability Class

Map finding to VRT entry: **Category > Subcategory > Variant**.

- Use most specific match available (variant > subcategory > category)
- If no exact match, use closest parent entry
- If VRT entry "Varies" or null, proceed to Step 2 with no default priority — see [Handling "Varies" Entries](#handling-varies-entries)

**Record**: `VRT Entry: [Category] > [Subcategory] > [Variant]`

### Step 2: LOOK UP VRT Baseline Priority

Consult [vrt-taxonomy.md]({baseDir}/references/vrt-taxonomy.md) for exact entry.

Baseline = standard severity for vulnerability class under typical conditions. **Starting point** — context in Step 3 may adjust up or down.

**Record**: `VRT Baseline: P[X]`

### Step 3: APPLY Context Modifiers

Context modifiers **bidirectional** — can raise OR lower severity based on specific circumstances. Every adjustment MUST be justified with concrete evidence, not speculation.

#### Modifiers That Can RAISE Severity

| Modifier | When to Upgrade | Example |
|---|---|---|
| **Data sensitivity** | Affected data more sensitive than VRT baseline assumes | IDOR exposing PHI/medical records vs. generic PII — upgrade P3 to P2 |
| **Scale of impact** | Vuln affects all users or tenants, not one | IDOR affecting every user account via sequential IDs vs. single record |
| **Criticality of target** | Target is financial system, healthcare platform, critical infrastructure | XSS on banking platform where session cookies enable fund transfers |
| **No authentication required** | Exploitable by unauthenticated attackers when baseline assumes authentication | Unauthenticated SSRF vs. authenticated-only SSRF |
| **Zero interaction** | No user interaction required when baseline assumes some | Stored XSS firing on page load vs. requires clicking hidden element |

#### Modifiers That Can LOWER Severity

| Modifier | When to Downgrade | Example |
|---|---|---|
| **Sandboxed/isolated environment** | Target is non-production or sandboxed | XSS on staging subdomain with no real user sessions |
| **Non-sensitive data** | Affected data less sensitive than baseline assumes | IDOR exposing only public profile usernames, not PII |
| **Complex preconditions** | Exploitation needs unlikely conditions (specific browser, race window, admin cooperation) | Reflected XSS only working in deprecated browser |
| **Limited scope** | Only affects single endpoint or user, not app-wide | CSRF on low-value preference change, not account-wide |
| **Strong mitigations in place** | Partial mitigations reduce real-world exploitability | SQLi behind WAF blocking most payloads — still exploitable but harder |

**Adjustment rules:**
- Upgrades need **concrete evidence** of elevated impact — not "this could be worse because..."
- Downgrades need **specific constraints** reducing exploitability — not "probably isn't that bad"
- Max adjustment: **one level** in either direction from VRT baseline without exceptional justification
- Two-level adjustments need documenting why VRT baseline fundamentally mismatched to target context

**Record**: `Context Modifiers: [List applied modifiers and direction, or "None — baseline matches context"]`

### Step 4: APPLY Program Constraints

- Check asset's `maxSeverity` cap from `scope.json`
- Check excluded vulnerability types from program policy
- Final severity CANNOT exceed `maxSeverity` for asset, regardless of VRT baseline or context modifiers

**Record**: `Program Cap: P[X] (maxSeverity: [value])` or `Program Cap: No cap`

### Step 5: VALIDATE Against Anti-Inflation Rules

Run through [Anti-Inflation Rules](#anti-inflation-rules) checklist. If any rule triggers, apply specified correction.

**Record**: `Anti-Inflation Check: [Rules checked, any triggered and correction applied]`

### Step 6: ASSIGN Final Severity

Combine results of Steps 1–5 into final severity assignment.

**Record**: `Final Severity: P[X] — [Critical/High/Medium/Low/Informational]`
**Record**: `Justification: [1-2 sentences explaining why this severity, referencing VRT entry and any adjustments]`

---

## Anti-Inflation Rules

Mandatory checks applied at Step 5. Each concrete and testable.

| # | Rule | Rationale | Violation Example |
|---|---|---|---|
| **R1** | VRT baseline is starting point. Context can adjust severity up or down, but adjustments beyond one level need exceptional documented justification. | VRT represents industry-standard severity for demonstrated findings. Wild deviations signal misclassification. | Rating P4 open redirect as P1 because "target is bank" |
| **R2** | "Could be chained" is NOT a severity modifier. Rate finding as-is. Chain impact documented separately via exploit-chaining skill only after full chain DEMONSTRATED. | Hypothetical chains infinite. Any P5 "could theoretically" chain to P1. Severity reflects demonstrated impact. | Rating open redirect as P2 because "could steal OAuth tokens" without demonstrating theft |
| **R3** | Missing controls are P5 unless exploitation demonstrated. Includes: missing security headers, absent rate limiting, no CAPTCHA, missing cookie flags, disabled logging. | Missing control is config observation, not exploit. Control absence must enable concrete attack you can show. | Rating missing CSP as P3 because "XSS would be easier" without finding actual XSS |
| **R4** | Theoretical impact ≠ actual impact. Severity based on what you DEMONSTRATED, not what "attacker could" do. | "Attacker could" is unbounded speculation. "I extracted user PII by..." is evidence. | Rating error-based SQLi as P1 because "attacker could extract all tables" when only confirmed detection without data extraction |
| **R5** | Program `maxSeverity` caps override all other ratings. If program caps asset at P3, P1-class finding on that asset reported as P3. | Programs set caps based on asset criticality and business context. Overriding caps wastes triage time and damages researcher credibility. | Submitting P1 finding on asset capped at P3 |
| **R6** | CVSS scores don't determine VRT priority. CVSS is input to CVE triage, not replacement for VRT classification. | CVSS measures theoretical max impact in ideal conditions. VRT reflects bug bounty norms for demonstrated findings. | Rating CVE as P1 solely because CVSS ≥ 9.0 without confirming exploitability |
| **R7 (Theoretical Exploit Rule)** | Demonstrated exploit needs non-standard HTTP client (raw socket, `ccurl hosttest GET <url>` (mode sets `--path-as-is`), custom URL builder bypassing language stdlib normalization, hand-crafted byte stream) OR depends on unverified downstream behavior → baseline = **P5 informational** until full chain demonstrated WITH exact non-standard client AND downstream behavior verified end-to-end. Specialist confidence "an attacker with the right tool would succeed" is INSUFFICIENT — the right tool must be used in the PoC. | Standard clients (browsers, Python `urllib`/`requests`, Go `net/url`, Node `URL`, default `curl`) normalize encodings (`..`, `%2e%2e`, double-encoding, CRLF) before bytes leave the process. Intermediaries (CDN, WAF, proxy, load balancer) re-normalize again. "Attacker would use raw socket" PoCs collapse to no-op when the standard client in the evidence chain already canonicalized the payload. Downstream-dependent claims ("ALB strips X, origin trusts header") without verified downstream response = speculation. | Rating path traversal P2 because PoC shows `requests.get(host + "/../admin")` returning 200 — but `requests` normalized the path to `/admin` before send, and standard `/admin` requires no traversal; or rating CRLF injection P1 because "with raw socket attacker injects `Set-Cookie`" without raw-socket PoC; or rating cache poisoning P2 because "cache layer would store unkeyed header" without confirmed second-request hit |
| **R8** | Dispatch priority is NOT severity. Director may prioritize P3 finding for dispatch due to chain potential, but finding remains P3 until chain exploitation proven. | Dispatch urgency reflects ROI calculation, not vulnerability severity. Conflating them inflates reports. | Recording finding as P1 because director dispatched as "Wave 1 priority" |
| **R9** | Version/banner disclosure + known CVE ≠ confirmed vulnerability. CVE must be exploited against target to claim its VRT severity. | Version matching is hypothesis, not confirmation. Backported patches, WAFs, config differences mean CVE may not apply. | Rating "Apache 2.4.49 detected" as P1 because CVE-2021-41773 exists, without confirming path traversal works |
| **R10** | Individual specialists assign standalone severity only. Chain severity assigned by exploit-chaining skill after demonstrating full chain. | Chain evaluation needs seeing all findings holistically. Individual specialists lack context for chain severity. | Specialist reporting CSRF finding as P1 because they noticed XSS on same host |
| **R11** | When severity borderline between two P-levels, default to LOWER level. | Under-rating by one level recoverable (triage team may upgrade). Over-rating causes rejection and reputation damage. | Rating reflected XSS with significant interaction requirements as P2 instead of P3 |
| **R12 (Enumeration Viability Rule)** | For enumeration-class findings, R4 demands the END-TO-END attack scenario be demonstrated, not the differential alone. Finding MUST document a realistic source from which an attacker obtains the required input. No documentable source → cap at **P5 informational**. See [Enumeration Viability Test](#enumeration-viability-test-r12). | A verbose-error/response differential proves an oracle exists, NOT that an attacker can drive it. Enumeration over a 122-bit-random keyspace with no input source is theoretical — the attacker has nothing to feed the oracle. R4 ("demonstrated impact") was misread as "differential demonstrated" rather than "attack demonstrated with realistic preconditions." | Rating a UUID existence oracle P4 because the response differs for valid vs. invalid UUIDs, with no demonstrated or documented source of valid target UUIDs — attack scenario is theoretical, finding is P5 |
| **R13 (Victim Identifier Acquisition Rule)** | A Broken Access Control / IDOR finding where the attacker authenticates as themselves (own cookie/token/JWT/session) but must supply a *victim's* unguessable identifier (GUIDv4/UUID, random token, opaque object ID ≥ ~64 bits) to reach another user's data is viable ONLY if the finding documents a realistic source from which an attacker obtains a *target user's* identifier. The attacker's own authentication supplies only the attacker's OWN id — never a victim's. No demonstrated or documented victim-identifier source → attacker precondition is unsatisfiable → **P5 informational** (ineligible standalone). See [GUID Identifier Acquisition Test](#guid-identifier-acquisition-test-r13). | A missing object-level authz check is real, but if the only way to know a victim's GUID is to already be that victim, no cross-user attack exists — the gap is unreachable. "I am authenticated" does not mean "I can obtain other users' GUIDs"; a cookie/JWT discloses only the bearer's own id. | Rating `GET /api/users/{uuid}` P4 because swapping your UUID returns another user's data, when the victim's UUID is never exposed to the attacker (not in shared links, referer, search/list responses, HATEOAS, JS bundles, or breach corpus, and not enumerable or predictable) — no attacker can acquire a target UUID |

---

## Race Condition / Resource Exhaustion: Victim Impact Test

Before rating any race condition or resource exhaustion finding above P4:

1. **Who affected?** Identify party suffering impact:
   - If requester's own account/payment method → self-harm
   - If another user's account/data → victim-targeted

2. **Cross-origin trigger?**
   - Can race condition be triggered via CSRF, XSS, or link click without victim's auth token?
   - If no: "attacker" must have victim's credentials, making this self-harm

3. **Classification:**
   - Self-harm only (no cross-origin trigger) → P4 at most (reliability bug)
   - Victim-targeted (cross-origin trigger exists) → rate by actual impact
   - Self-harm but financial (duplicate charges to own card) → P4 (user can dispute with Stripe; no involuntary victim)

4. **Exception:** If race condition bypasses business limit (free trial abuse, coupon reuse, quantity override), IS security finding regardless of self/victim distinction, because platform suffers financial loss.

---

## Enumeration Viability Test (R12)

Applies to any finding classified under an enumeration-class VRT line: `Username/Email Enumeration`, `User Enumeration` (Automatic/Manual), resource/object enumeration, existence oracles. Run at Step 5 alongside Anti-Inflation Rules.

An enumeration finding has two parts: (1) the **oracle** — a differential (verbose error, timing, status code, response shape) that distinguishes valid from invalid inputs; (2) the **input source** — where an attacker realistically obtains inputs to feed the oracle. R4 requires BOTH demonstrated. A proven oracle with no realistic input source is theoretical — attacker has nothing to enumerate against.

**Required:** document a realistic source for the input the attack consumes.

| Input type | Acceptable enumeration sources |
|---|---|
| Email address | Predictable format (firstname.lastname@company.com), data breach corpus, OSINT, scraped corporate directory |
| Username | Same as email; published org chart |
| Sequential ID (integer) | Discovered via testing; predictable range |
| UUID (122-bit random) | JS bundle leak; HATEOAS response from lower-privilege role; predictable generation (UUIDv1 timestamp); third-party integration that stores UUIDs |

**No documentable source → severity capped at P5 informational.** The differential may be real; the attack scenario is not.

**UUID existence oracle (specific rule):** any "UUID existence oracle" finding requires EITHER (a) a demonstrated UUID enumeration source within the engagement (one of the UUID-row sources above, shown working), OR (b) a documented public source of the target program's UUIDs (e.g., a disclosed bug report citing real UUIDs). Without (a) or (b): **P5**.

**Record** (in the Anti-Inflation Check line): `R12 ✓ [input source documented: <source>]` or `R12 → P5 cap [no input source]`.

---

## GUID Identifier Acquisition Test (R13)

Applies to any Broken Access Control / IDOR finding where (a) the object is addressed by an unguessable identifier (UUIDv4, random token, opaque ID ≥ ~64 bits) AND (b) the attacker authenticates as themselves (own cookie/token/JWT/session) to read or modify *another* user's object. Run at Step 5 alongside the Anti-Inflation Rules. Sibling of the [Enumeration Viability Test (R12)](#enumeration-viability-test-r12): R12 governs differential *oracles*; R13 governs *authenticated cross-user object access*.

A GUID-keyed IDOR finding has two parts: (1) the **authz gap** — the server returns or modifies object X without verifying the caller owns X; (2) the **target acquisition** — where an attacker realistically obtains a *victim's* identifier to put in the request. R4 (demonstrated impact) requires BOTH. A proven authz gap with no realistic way to learn a victim's GUID is theoretical — the attacker is authenticated but has no one to target.

**Authentication is not acquisition.** The attacker's own cookie / JWT / token / session reveals only the *attacker's own* identifier. It does not disclose any other user's GUID. "The endpoint is authenticated and I can swap the GUID for another and get data back" is necessary but NOT sufficient — the finding must show where a *victim's* GUID comes from.

**Required:** document a realistic source for a *victim's* identifier (mirrors the R12 source table, plus IDOR-specific leak vectors):

| Identifier type | Acceptable acquisition sources for a *victim's* identifier |
|---|---|
| UUID / GUID (122-bit random) | Leaked to the attacker by the app itself (another endpoint's response, search/list result, HATEOAS link, shared-resource member roster, notification, invite/share link, automated email); exposed in a URL shared between users; referer leakage to an attacker-controlled host; JS bundle leak; predictable generation (UUIDv1 timestamp+MAC); third-party integration that stores/echoes the UUID; disclosed public bug report citing real UUIDs |
| Random / opaque token | Same as above — must be observable by the attacker, not only by the legitimate owner |
| Sequential / predictable ID | Trivially obtained — R13 does NOT gate these; they are already P3-class iterable IDOR per VRT |

The source must be reachable **by the attacker**. A GUID that only ever appears inside the victim's own authenticated session — never shared, leaked, enumerable, or echoed to other parties — has no attacker-reachable source.

**No documentable victim-identifier source → severity capped at P5 informational (ineligible standalone).** The missing-authz-check observation may be real and worth a defense-in-depth note recommending an object-level authorization check, but it is NOT a reportable BAC finding. If an in-scope endpoint *does* leak victim GUIDs to the attacker, document it — that leak is the acquisition source (and may itself be a chain component handled by the exploit-chaining skill).

**Record** (in the Anti-Inflation Check line): `R13 ✓ [victim-id source: <source>]` or `R13 → P5 cap [no victim-id source]`.

---

## Handling "Varies" Entries

~20% of VRT entries have no fixed priority (null or "Varies"). Includes Race Condition, Path Traversal, Cache Poisoning, CORS, HTTP Request Smuggling, Privilege Escalation, others.

**Process for "Varies" entries:**

1. **Start from demonstrated impact**, not vulnerability class name
2. **Map impact** to closest fixed-priority VRT entry matching what was achieved
3. **Document mapping** explicitly

| Vulnerability | Demonstrated Impact | Maps To | Priority |
|---|---|---|---|
| Race condition | Duplicate $10 coupon once | Limited financial impact | P4 |
| Race condition | Transfer funds between accounts | Unauthorized fund transfer | P1 |
| Path traversal | Read /etc/passwd | Local file inclusion | P1 |
| Path traversal | Read non-sensitive config files | Non-sensitive data exposure | P5 |
| CORS | Read authenticated API responses cross-origin | Cross-origin data theft | P2–P3 |
| CORS | Reflect arbitrary Origin, no cookies sent | No demonstrated impact | Not reportable |
| Cache poisoning | Serve XSS payload to other users | Stored XSS equivalent | P2 |
| Cache poisoning | Cache non-sensitive error page | Limited impact | P4–P5 |

**Critical rule**: "Varies" is NOT invitation to assume high severity. Means "prove the impact and rate accordingly."

---

## Severity Output Format

Every severity classification MUST include this structured block in finding output:

```
## Severity Classification

**VRT Entry**: [Category] > [Subcategory] > [Variant]
**VRT Baseline**: P[X]
**Context Modifiers**: [List any applied with direction (↑/↓) and justification, or "None — baseline matches context"]
**Program Cap**: P[X] (maxSeverity: [value]) or "No cap"
**Anti-Inflation Check**: [Rules validated, any triggered]
**Final Severity**: P[X] — [Critical/High/Medium/Low/Informational]
**Justification**: [1-2 sentences explaining rating, referencing evidence]
```

**Example — well-rated finding:**
```
## Severity Classification

**VRT Entry**: Cross-Site Scripting (XSS) > Reflected > Non-Self
**VRT Baseline**: P3
**Context Modifiers**: None — standard reflected XSS on authenticated endpoint, baseline matches context
**Program Cap**: No cap
**Anti-Inflation Check**: R1 ✓, R2 ✓ (no chain claimed), R4 ✓ (demonstrated alert(document.domain)), R7 ✓ (standard browser execution, no non-standard client), R11 ✓
**Final Severity**: P3 — Medium
**Justification**: Reflected XSS confirmed with JavaScript execution in victim's browser context on main application domain. No elevation factors — standard P3 per VRT.
```

**Example — context-adjusted finding:**
```
## Severity Classification

**VRT Entry**: Broken Access Control (BAC) > IDOR > View Sensitive Information (Iterable Object Identifiers)
**VRT Baseline**: P3
**Context Modifiers**: ↑ Data sensitivity — endpoint returns full medical records (PHI) including diagnoses, medications, SSN. Healthcare platform context elevates impact beyond standard PII exposure.
**Program Cap**: No cap
**Anti-Inflation Check**: R1 ✓ (one-level upgrade with documented justification), R2 ✓, R4 ✓ (demonstrated PHI extraction for 3 test accounts)
**Final Severity**: P2 — High
**Justification**: IDOR via sequential patient_id exposes complete PHI records. Elevated from P3 baseline due to healthcare regulatory context (HIPAA) and sensitivity of exposed data (medical diagnoses, SSN).
```

---

## Edge Cases

### Context-Dependent Severity Within Same Class

VRT intentionally distinguishes variants of same vulnerability class:

| Finding | VRT Path | Priority |
|---|---|---|
| IDOR modify/view sensitive data (iterable IDs) | BAC > IDOR > Modify/View Sensitive Information (Iterable) | P1 |
| IDOR modify sensitive data (iterable IDs) | BAC > IDOR > Modify Sensitive Information (Iterable) | P2 |
| IDOR view sensitive data (iterable IDs) | BAC > IDOR > View Sensitive Information (Iterable) | P3 |
| IDOR modify/view sensitive data (GUID/UUID) | BAC > IDOR > Modify/View Sensitive Information (GUID/UUID) | P4 |
| IDOR view non-sensitive data | BAC > IDOR > View Non-Sensitive Information | P5 |

**Match most specific variant**, not subcategory. "IDOR" not automatically P1.

The GUID/UUID variants above assume the attacker can obtain a *victim's* identifier. If the finding does not document a realistic victim-identifier source, the [GUID Identifier Acquisition Test (R13)](#guid-identifier-acquisition-test-r13) caps it at P5 — the P4 baseline does not apply to an unreachable cross-user attack.

### Chain Severity

- Individual findings ALWAYS rated at **standalone severity** by specialist
- Chain severity is **separate rating** produced ONLY by exploit-chaining skill after demonstrating full chain
- Chain severity follows VRT for **combined impact class**, not arithmetic on component severities
- Example: Open redirect (P4) + OAuth redirect_uri manipulation (demonstrated) = Account Takeover = P2. Open redirect remains P4 standalone.

### Platform-Specific Submission

When submitting findings to non-Bugcrowd platforms:

| VRT | Bugcrowd | HackerOne | Intigriti |
|---|---|---|---|
| P1 | P1 — Critical | Critical | Exceptional/Critical |
| P2 | P2 — Severe | High | High |
| P3 | P3 — Moderate | Medium | Medium |
| P4 | P4 — Low | Low | Low |
| P5 | P5 — Informational | Do not submit | Do not submit |

Use VRT classification for severity field. Platform-specific CVSS calculators are supplementary, not authoritative.

---

## C7 Directive — For Specialist Briefs

Include directive in every specialist brief (alongside C6 for critical-thinking):

> **Vulnerability Rating Directive (C7)**: All severity classifications MUST use vulnerability-rating skill. Follow Severity Decision Algorithm: (1) identify VRT category, (2) look up VRT baseline priority from taxonomy, (3) apply context modifiers — can raise or lower but must be evidence-justified, (4) apply program maxSeverity cap, (5) validate against anti-inflation rules, (6) assign final severity with structured Severity Classification block. Don't use informal Critical/High/Medium/Low labels without mapping to P1-P5 via VRT. Don't inflate severity based on hypothetical chains — rate finding as-is.

---

## References

- [VRT Overview]({baseDir}/references/vrt-overview.md) — How VRT works, P1-P5 definitions, platform mapping, handling "Varies" entries
- [VRT Taxonomy]({baseDir}/references/vrt-taxonomy.md) — Full flattened lookup table of all VRT entries sorted by priority
- Bug Triage (`${CLAUDE_PLUGIN_ROOT}/skills/bug-triage-methodology/SKILL.md` or `${CLAUDE_PLUGIN_ROOT}/skills/bug-triage-methodology/SKILL.md`) — Vulnerability identification and quality gate (uses this skill for severity)
- Finding Handoff (`${CLAUDE_PLUGIN_ROOT}/skills/finding-handoff/SKILL.md` or `${CLAUDE_PLUGIN_ROOT}/skills/finding-handoff/SKILL.md`) — Finding lifecycle management (uses this skill for severity)
- Exploit Chaining (`${CLAUDE_PLUGIN_ROOT}/skills/exploit-chaining/SKILL.md` or `${CLAUDE_PLUGIN_ROOT}/skills/exploit-chaining/SKILL.md`) — Chain severity assignment (only path to chain-based severity upgrades)
