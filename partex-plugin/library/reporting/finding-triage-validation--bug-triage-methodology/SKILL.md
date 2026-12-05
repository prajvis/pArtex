---
name: bug-triage-methodology
description: "Decision framework for vuln identification + triage. Kills false positives, hallucinated findings, inflated severity via PROBE → CONFIRM → EXPLOIT → POC cycle w/ quality gates. Security testing, vuln assessment, bug bounty hunting."
---

# Bug Triage — Vulnerability Identification & Quality Gate

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

Enforces disciplined evidence-based approach to finding/reporting security vulns. Every potential finding MUST pass through full cycle before recording. No exceptions.

## Why This Exists

Automated and AI-assisted security testing produces noise. Common failure modes:

- **False positives**: "Parameter reflected in response" reported as XSS (no execution)
- **Stored-payload illusion**: Server accepts/stores payload → assumed exploitable. Storage without demonstrated execution at dangerous sink = no finding. Generalizes "text rendering ≠ XSS" to all injection classes (SQLi, SSTI, HTML, CSV, CRLF, file upload, log).
- **Severity inflation**: Informational findings dressed up as Critical
- **Hallucinated bugs**: Vulns assumed from indirect signals without proof
- **No-impact findings**: Technically true but exploitable by no one

Skill eliminates all by requiring **proof before claims**.

---

## The Decision-Making Cycle

Every potential vuln MUST progress through four phases in order. No phase skipped.

### Phase 1: PROBE

Gather indicators that vuln class may be present.

- Identify attack surface: endpoints, parameters, headers, file uploads, APIs
- Look for signals: error messages, reflection, unusual behavior, version disclosure
- Map tech stack: frameworks, languages, middleware, CDN, WAF
- Note interesting behaviors but DO NOT conclude anything yet

**Output**: List of candidate vuln classes with supporting indicators.

**What PROBE is NOT**: PROBE doesn't produce findings. "Interesting response" is not a bug.

### Phase 2: CONFIRM

Validate suspected vuln exists.

- Craft targeted requests testing specific vuln hypothesis
- Vary payloads to distinguish real vulns from coincidental behavior
- Test boundary conditions — does behavior change with different inputs?
- Rule out false positives explicitly:
  - Is reflection rendered in dangerous context?
  - Is redirect followed by browser?
  - Is IDOR returning another user's data?
  - Does status code difference mean anything?

**Output**: Confirmed or denied vuln with evidence (request/response pairs).

**What CONFIRM is NOT**: Seeing 403 become 200 is not confirmation of auth bypass — must verify what 200 returns.

#### Mass Assignment: Mandatory UI Cross-Reference

For any finding classified as mass assignment or "unintended field write," CONFIRM phase MUST include negative test verifying field is not exposed in app UI:

1. Search Caido HTTP History for browser-initiated requests to same endpoint containing field name
2. Search JS bundles for form field definitions or API payload construction including field
3. Check rendered app pages interacting with endpoint (may be multiple — onboarding, settings, checkout, etc.)

Field IS present in browser-initiated requests or JS form code → finding **fails CONFIRM**, reject as intended functionality. Don't proceed to EXPLOIT or POC.

Field being writable is not sufficient evidence of mass assignment. Must prove field is writable **AND** not intended writable at user's privilege level.

### Phase 3: EXPLOIT

Demonstrate real-world impact by exploiting confirmed vuln.

- Execute vuln to show tangible impact:
  - **Data exfiltration**: retrieve sensitive data you should not have access to
  - **Access control bypass**: perform unauthorized action and show result
  - **Code execution**: execute code and show output
  - **Account takeover**: gain access to another user's session/account
  - **Privilege escalation**: perform action as higher-privileged role
- Document full exploit chain if multiple steps required
- Note prerequisites (auth level, specific state, timing)
- **All web-based exploitation MUST route through Caido** (HTTP proxy) so requests/responses captured in project log. Use cURL only as last resort when Caido unavailable or request can't be proxied (e.g., raw TCP, non-HTTP).

**Output**: Evidence of real impact — screenshots, response bodies, extracted data.

**What EXPLOIT is NOT**: Theoretical impact statements. "An attacker could..." without doing it is not exploitation.

#### Mandatory Negative Tests Before Recording

Before any finding passes EXPLOIT phase, verify these negative conditions:

1. **Not a crash**: Endpoint returns 500 → NOT successful exploitation. Server crashed because couldn't process request without auth context. No data read or written. Missing middleware resulting in crash is informational (P5) unless you can demonstrate specific impact beyond crash.
2. **Not self-harm**: Exploiting finding requires victim's own auth token and there's no CSRF or cross-origin vector to trigger it → "victim" is the "attacker." Self-inflicted race conditions, resource exhaustion on your own account, duplicate charges to your own payment method = reliability bugs, not security vulns. Classify as P5 informational unless you can demonstrate victim-targeted exploitation.
3. **Not a configuration observation**: Evidence consists entirely of response headers (ACAO:*, missing Origin validation, missing security headers) without working PoC demonstrating data theft or unauthorized action → observation, not finding. Configuration observations = P5 informational. To upgrade: provide working cross-origin PoC exfiltrating data or performing unauthorized action.
4. **Not on different origin**: XSS or code execution on domain other than app's primary domains (e.g., S3 bucket, CDN, blob storage) → same-origin policy isolates from app session. Downgrade by at least one severity tier unless you can demonstrate chain bridging origin gap with concrete evidence (not speculation).
5. **Not intended functionality**: Behavior matches what program description or app UI already does → not a vuln. Check program's scope notes, app's JS, and Caido HTTP History for browser-initiated requests before concluding something is "unauthorized."
6. **Not stored without execution**: Payload accepted/stored by server but no evidence dangerous sink renders or evaluates it → storage alone = no finding. Applies to ALL injection classes — stored XSS, HTML injection, SQLi (2nd-order), SSTI, CSV injection, CRLF/header injection, log injection, file upload. Must show payload reaches dangerous sink AND triggers execution in target context (victim browser for XSS, DB engine for SQLi, template engine for SSTI, spreadsheet app for CSV). Storage observation = P5 informational unless execution proven.
7. **Not downstream-dependent without end-to-end proof** (Downstream-Dependent Verdict Rule): Exploit chain turns on downstream service's interpretation of attacker-controlled input → TRUE_POSITIVE REQUIRES end-to-end demonstration. Covers path traversal, URL manipulation, SSRF, server-side request forgery, OAuth `redirect_uri` bypass, SSO `discoveryUrl` fetch, cache deception, request smuggling, deserialization gadget chains, SAML `AssertionConsumerService` redirect, signed-URL key injection, and any class where server forwards attacker input to second hop (filesystem, HTTP fetch, parser, signer, cache key). Required proof = actual data retrieved attacker should not access / actual SSRF callback received / actual unauthorized state change executed / actual gadget reached sink. Server-side input-validation gap alone, without proven downstream impact, = P5 informational (defense-in-depth recommendation, NOT reportable finding). **Proxy-normalization caveat**: if testing proxy (Caido, Burp, mitmproxy) normalizes attacker-controlled input before forwarding (URL-decodes, collapses `..`, re-encodes, canonicalizes), MUST retry with non-normalizing client BEFORE issuing verdict. Use `ccurl hosttest GET <url>` (mode sets `--path-as-is`), urllib3 with `request_path` preserved, raw TCP socket, or `nc` send. Proxy normalization = tooling artifact, NOT security mitigation. Verdict issued on proxy-mangled trace = invalid.
8. **Not dependent on an unobtainable victim identifier** (Victim Identifier Acquisition Rule): Finding is a Broken Access Control / IDOR where the attacker authenticates as themselves (own cookie/token/JWT/session) but must supply a *victim's* unguessable identifier (GUID/UUID, random token, opaque object ID) to reach the other user's data. The attacker's own authentication reveals only the attacker's own id — never a victim's. **Authentication ≠ acquisition.** If there is no demonstrated or documented realistic source for a *target user's* identifier (leaked in an app response / HATEOAS link / shared URL / referer / JS bundle, enumerable, or predictably generated), the attacker precondition is unsatisfiable: the missing object-level authz check is real but unreachable cross-user. Classify P5 informational / defense-in-depth, NOT a reportable finding. Does not apply to sequential/predictable ids (trivially obtained) or when the GUID is genuinely leaked to the attacker. See vulnerability-rating R13 GUID Identifier Acquisition Test. To upgrade: demonstrate or document where the attacker obtains a victim's GUID.

#### Execution Verification Checklist — Stored Payloads

For any finding where payload is persisted server-side, verify execution proof matches injection class before recording. Storage column = what you observed. Execution column = what MUST also be proven.

| Class | Storage observed | Execution proof required |
|---|---|---|
| Stored XSS | Payload in DB / profile / comment / filename | DOM shows script element rendered + JS fires in victim browser. `textContent` rendering ≠ XSS; HTML-escaped output (`&lt;`) ≠ XSS. Need `innerHTML`-style sink + alert/exfil firing in another user's session. |
| HTML injection | `<h1>`/`<a href>` in stored field | Element rendered in victim DOM (live inspector screenshot or response showing raw tag), not escaped entity. Must show victim impact: phishing overlay, content spoof, link redirect — not own-account self-render. |
| SQLi (2nd-order / stored) | Quote/payload persisted | Query behavior changes — UNION returns rows, error message reveals query, time-based delay reproducible, blind boolean differential. Storing `' OR 1=1--` without query alteration = no SQLi. |
| SSTI | `{{7*7}}` / `${7*7}` / `<%= %>` stored | Rendered output shows `49` (or engine-specific eval result), not literal expression. RCE primitive (`__class__`, `Runtime.exec`, etc.) reaches output. |
| CSV / formula injection | `=cmd\|'/c calc'!A1` in export field | Downloaded XLSX/CSV opened in Excel/LibreOffice executes formula. Without spreadsheet-side eval proof = informational at most; many programs explicitly OOS. |
| File upload (active content) | `.html`/`.svg`/`.xml`/`.swf` accepted | Served with executable `Content-Type` (`text/html`, `image/svg+xml`) AND no `Content-Disposition: attachment` AND same-origin as app session. `text/plain` or `attachment` = browser won't execute. |
| CRLF / header injection | `\r\n` accepted in stored field | Stored value emitted into HTTP response header, splits response, attacker-controlled header (`Set-Cookie`, `Location`) reaches victim. Storage alone = no impact. |
| Log injection | Payload in log line | Log parser/SIEM evaluates payload as query/command OR log viewer renders payload as HTML in analyst UI. Plain text logs = informational. |
| Open redirect (stored) | Attacker URL stored in redirect param | Server emits `Location: <attacker>` AND victim browser follows. Stored URL without redirect emission = no finding. |
| XXE (stored XML) | XML payload accepted | Parser resolves external entity — out-of-band DNS/HTTP callback OR file read in response. Accepting `<!DOCTYPE>` without resolution = no finding. |

Storage proof ≠ execution proof. Both required.

### Phase 4: PROOF OF CONCEPT (POC)

Create clean reproducible proof-of-concept.

- Write step-by-step reproduction instructions a human can follow
- Include all necessary requests as **Caido replay steps** (preferred) or cURL commands (fallback)
- Specify prerequisites: auth state, account type, timing requirements
- Show expected vs actual behavior at each step
- Include evidence: response bodies, screenshots, extracted data
- State impact clearly and accurately — no inflation
- Reference Caido project log entries where exploit requests captured

**Output**: Complete self-contained PoC anyone can reproduce, with Caido request/response evidence.

---

## Progress Tracking

After each iteration of cycle, assess progress honestly:

| Status | Definition | Action |
|---|---|---|
| **NO PROGRESS** | No new indicators, no confirmed vulns, no successful exploitation | Increment stall counter |
| **MINOR PROGRESS** | New indicators found or partial confirmation, but no exploitable finding yet | Reset stall counter |
| **MAJOR PROGRESS** | Vuln confirmed and exploitation shows real impact | Reset stall counter |
| **COMPLETE** | Full POC created with proven impact | Record finding |

### The Three-Strike Rule

If **three consecutive iterations** produce **NO PROGRESS**:

1. **First**: Pivot to different attack vector or technique within same vuln class
2. **Second**: Pivot to entirely different vuln class on same target
3. **Third**: Abandon current objective and move to next target/endpoint

Do NOT keep grinding on dead end. Pivoting early beats wasting cycles.

---

## The Quality Gate

**Before ANY finding is recorded, it MUST pass ALL applicable checks:**

### Impact Validation Checklist

| Question | Required Evidence |
|---|---|
| Can you access data you should not be able to? | Show actual data retrieved |
| Can you perform unauthorized actions? | Show completed action and its result |
| Can you execute code? | Show execution output |
| Can you take over accounts? | Show access to victim's session/data |
| Can you escalate privileges? | Show elevated action performed |
| Can you cause financial impact? | Show transaction/balance change |

Can't answer YES with evidence to at least one → NOT a reportable finding.

### Non-Issues Catalog

These are explicitly NOT valid findings without additional proof of impact:

| Observation | Why It's Not a Bug | What Would Make It a Bug |
|---|---|---|
| Parameter reflected in response | Reflection alone is not XSS | Must execute JavaScript in victim's browser context |
| Stored payload without sink rendering | Storage ≠ execution. Generalizes across all injection classes | Must prove dangerous sink renders/evaluates stored payload in target context — see Execution Verification Checklist |
| HTML output as escaped entities | `&lt;script&gt;` is text content, not script | Must show raw `<script>` rendered via `innerHTML`-equivalent sink in victim DOM |
| File upload accepts dangerous extension | Filename validation gap, not exploit | Must show file served with executable `Content-Type` + no `Content-Disposition: attachment` + same-origin victim impact |
| Stored SQL meta-characters | Quote/comment accepted ≠ injection | Must show query behavior change — UNION rows, error, time delay, blind differential |
| Stored template syntax (`{{}}`, `${}`) | Literal expression stored ≠ SSTI | Must show engine evaluates expression in rendered output |
| Stored CRLF / `\r\n` accepted | Storage of control chars ≠ header injection | Must show split response with attacker-controlled header reaching victim |
| CSV cell starts with `=`/`+`/`-`/`@` | Storage alone ≠ formula injection (most programs OOS) | Must show formula executes in target spreadsheet app, victim impact, program scope allows |
| Different HTTP status codes for valid/invalid users | Status code difference is information disclosure at best | Must demonstrate account enumeration leading to compromise |
| JSONP callback injection | Executes on the attacker's own domain | Must exfiltrate authenticated data cross-origin |
| Open redirect via parameter | Redirect alone is low impact | Must chain with OAuth token theft or phishing with session |
| Missing security headers | Configuration weakness, not exploitable | Must demonstrate actual exploitation (e.g., clickjacking leading to action) |
| Self-XSS | Only affects the attacker's own session | Must chain with CSRF or social engineering for victim impact |
| XSS on non-application domain (S3, CDN, blob storage) | Same-origin policy isolates execution from application session | Must demonstrate a working chain that bridges the origin gap to the application's auth context — speculative chains are not findings. Max P4 without a proven chain. |
| CSRF on non-state-changing action | No harmful action performed | Must change password, email, or perform financial transaction |
| Verbose error messages | Information disclosure only | Must reveal credentials, internal IPs leading to further exploitation, or source code |
| Cookie without HttpOnly flag | Does not mean cookie is stolen | Must demonstrate XSS + cookie exfiltration in a single chain |
| Missing `HttpOnly` / `Secure` / `SameSite` on third-party analytics/marketing cookie (`_ga`, `_ga_*`, `_gid`, `_fbp`, `_hjid`, `_hjSession*`, `__cf_bm`, `ajs_*`, `mp_*`, `optimizelyEndUserId`) | Cookie owned by third-party vendor (Google, Meta, Hotjar, Cloudflare, Segment, Mixpanel, Optimizely) — target has no remediation authority and cookie carries no auth/session state. Classify via `cookie.is` lookup before reporting. See cookie-security skill `references/cookie-purpose-classification.md`. | Must demonstrate cookie is first-party + carries session/auth/CSRF material; lookup must NOT return tracker classification |
| Internal IP disclosure | Informational only | Must demonstrate SSRF using the disclosed IP to access internal services |
| GraphQL introspection enabled | Schema knowledge alone is not a vulnerability | Must demonstrate data access or mutation that bypasses authorization |
| Rate limiting absent | Missing control, not an exploit | Must demonstrate actual brute force leading to account compromise |
| Unauthenticated endpoint returning 200 OK | Status code proves endpoint exists, not that access control is broken | Must demonstrate sensitive data in response body, state-changing action performed without authorization, or privilege boundary crossed. A 200 with generic, empty, or public data is not exploitable |
| Server accepts attacker-controlled input destined for downstream service (path traversal in `fileKey`, SSRF URL accepted, OAuth `redirect_uri` stored, SSO `discoveryUrl` taken, deserialization payload reaches parser) | Input-validation gap ≠ exploitation. Downstream may sanitize, normalize, reject, or never fetch. Server-side gap alone = defense-in-depth recommendation | Must show end-to-end: actual file content retrieved from traversal, actual SSRF callback received at attacker host, actual OAuth code delivered to attacker URL, actual unauthorized state change. If proxy normalized payload during testing, retry with `ccurl hosttest GET <url>` / urllib3 `request_path` / raw TCP before verdict |
| Authenticated IDOR/BAC keyed on a victim's GUID/UUID with no obtainable identifier source | Attacker authenticates as themselves but cannot learn any victim's unguessable id; own cookie/JWT discloses only the attacker's own id. Missing object-level authz check is real, but no cross-user attack is reachable — "authenticated" ≠ "can obtain victim GUIDs" | Must document a realistic source for a *victim's* GUID — leaked in an app response / HATEOAS / shared link / referer / JS bundle, enumerable, or predictably generated (per vulnerability-rating R13 GUID Identifier Acquisition Test). Sequential/predictable ids are already viable (P3-class) and exempt |

---

## Severity Classification

**All severity classification is handled by the vulnerability-rating (`${CLAUDE_PLUGIN_ROOT}/skills/vulnerability-rating/SKILL.md` or `${CLAUDE_PLUGIN_ROOT}/skills/vulnerability-rating/SKILL.md`) skill.** Single source of truth for P1–P5 ratings across all agents and skills.

When you reach this phase, follow Severity Decision Algorithm defined in that skill: identify VRT class → look up baseline → apply context modifiers → apply program caps → validate against anti-inflation rules → assign final severity with structured Severity Classification block.

Key principles:
- Use Bugcrowd VRT as universal baseline regardless of platform
- Context can adjust severity up or down, but adjustments must be evidence-justified
- VRT baseline is starting point — not floor, not ceiling
- "Could be chained" is not a severity modifier — rate finding as-is
- Borderline → default to lower P-level

---

## Applying the Cycle — Workflow

```
┌─────────────────────────────────────────────────┐
│                  START TESTING                    │
└─────────────┬───────────────────────────────────┘
              │
              ▼
┌─────────────────────────────────────────────────┐
│  PHASE 1: PROBE                                  │
│  Identify attack surface, gather indicators      │
└─────────────┬───────────────────────────────────┘
              │
              ▼
┌─────────────────────────────────────────────────┐
│  PHASE 2: CONFIRM                                │
│  Validate vulnerability with targeted tests      │
│  Rule out false positives explicitly             │
└─────────────┬───────────────────────────────────┘
              │
         ┌────┴────┐
         │ Valid?   │
         └────┬────┘
        NO    │    YES
         │    │     │
         ▼    │     ▼
    ┌─────┐   │  ┌──────────────────────────────────┐
    │STOP │   │  │  PHASE 3: EXPLOIT                 │
    │     │   │  │  Demonstrate real-world impact     │
    └─────┘   │  │  Show actual data / access / exec  │
              │  └─────────────┬────────────────────┘
              │                │
              │           ┌────┴────┐
              │           │Impact?  │
              │           └────┬────┘
              │          NO    │    YES
              │           │    │     │
              │           ▼    │     ▼
              │     ┌─────┐   │  ┌──────────────────────────────────┐
              │     │STOP │   │  │  PHASE 4: POC                    │
              │     │     │   │  │  Create reproducible proof        │
              │     └─────┘   │  │  Classify severity per VRT        │
              │               │  └─────────────┬────────────────────┘
              │               │                │
              │               │                ▼
              │               │         ┌──────────────┐
              │               │         │ RECORD BUG   │
              │               │         └──────────────┘
              │               │
              ▼               ▼
    ┌─────────────────────────────────────────────┐
    │  Assess Progress:                            │
    │  NO PROGRESS → increment stall counter       │
    │  MINOR/MAJOR PROGRESS → reset stall counter  │
    │  3 consecutive NO PROGRESS → PIVOT or STOP   │
    └─────────────────────────────────────────────┘
```

---

## Independent Verification Mode

When this skill loaded by dedicated `bug-triage` agent (vs inline by specialist during testing), operate as independent verifier. Specialist already completed PROBE→CONFIRM→EXPLOIT→POC and returned POTENTIAL_FINDING. Job: verify their work, not redo it.

**Verification principles:**

1. **Form your own hypothesis first.** Read raw evidence (Caido requests/responses, FINDING file) before reading specialist's verdict or severity. Ask: "What does this evidence demonstrate?" Anchor to evidence, not specialist's narrative.
2. **Verify, don't assume.** Specialist claims they ran negative tests — verify evidence supports claim. Specialist saying "not self-harm" without showing cross-origin attack vector hasn't run the test.
3. **Check for skipped phases.** Did specialist jump from PROBE to POC? Is there evidence of CONFIRM (differential responses, boundary testing) and EXPLOIT (demonstrated impact, not bug existence)?
4. **Apply structured skepticism.** For each claim in FINDING file, ask:
   - Does evidence chain have logical gaps?
   - Are stated preconditions achievable given scope constraints?
   - Is timing window realistic given observed response latencies?
   - Does impact claim match what response data shows?
5. **Don't reject what you can't reproduce.** Finding documents race condition or timing-dependent exploit with coherent evidence (ordered Caido requests showing sequence, response data confirming outcome) → don't reject solely because you can't re-execute timing. Assess evidence coherence, not reproducibility of transient state. Flag timing-dependent findings with note: "Cannot independently verify execution timing — evidence chain is logically coherent."
6. **Mass Assignment special handling.** For mass assignment findings, independently verify field is NOT sent by app UI. Search Caido HTTP History and JS bundles. Mandatory cross-reference, not optional.

### Triage Agent Output Format

When operating in Independent Verification Mode, return this structured verdict:

```markdown
### Triage Verdict: [TRUE_POSITIVE | FALSE_POSITIVE | NEEDS_MORE_EVIDENCE]

**Original Finding**: [finding file path]
**Specialist**: [agent name that produced this finding]
**Vulnerability Class**: [class]
**Target**: [host + endpoint]

**Claimed Severity**: P[X] / **Validated Severity**: P[Y]
**Severity Discrepancy**: [None | Inflated by N levels — reason | Deflated by N levels — reason]

**Negative Tests**:
- Not a crash: [PASS/FAIL — detail]
- Not self-harm: [PASS/FAIL — detail]
- Not config observation: [PASS/FAIL — detail]
- Not different origin: [PASS/FAIL — detail]
- Not intended functionality: [PASS/FAIL — detail]
- Not stored without execution: [PASS/FAIL — class + sink evidence | N/A if not injection]
- Not downstream-dependent without end-to-end proof: [PASS/FAIL — actual sink-side impact shown (data retrieved / SSRF callback / state change) | N/A if not downstream-dependent class] (Proxy normalization: [None observed | Detected — retest with non-normalizing client confirmed | Detected — verdict BLOCKED until retest])
- Not dependent on an unobtainable victim identifier: [PASS/FAIL — victim-GUID source documented (leak / HATEOAS / shared-link / referer / JS bundle / enumerable / predictable) | N/A if not an authenticated GUID-keyed BAC/IDOR]

**Impact Validated**: [Yes — which checklist item satisfied, with evidence | No — reason]

**Evidence Coherence**: [Coherent / Gaps identified — list gaps]

**Evidence Gaps** (NEEDS_MORE_EVIDENCE only):
- [Specific missing evidence item 1]
- [Specific missing evidence item 2]

**Reason** (FALSE_POSITIVE only):
[Cite specific Non-Issues Catalog entry or negative test failure. Be precise.]

**Notes**:
[Any caveats, timing-dependent flags, or observations about evidence quality]
```

---

## Rules

1. **Evidence before assertions.** Never claim vuln exists without proof of exploitation.
2. **No severity inflation.** Use VRT. P4 is P4, not P2 because "it could be chained."
3. **No theoretical chains.** Chain requires three unproven steps → not a finding.
4. **Prove the negative.** Ruling something out → document WHY it's not exploitable.
5. **Pivot fast.** Three strikes with no progress → move on. Don't perseverate.
6. **Report what you found, not what you wish you found.** Accuracy builds credibility.
7. **Storage ≠ execution.** Stored payload without proven sink-side execution = no finding. Generalizes "text rendering ≠ XSS" across all injection classes — SQLi, SSTI, HTML, CSV, CRLF, file upload, log, XXE. See Execution Verification Checklist under Phase 3.
8. **Downstream-dependent verdicts demand end-to-end proof.** Finding turns on downstream service's interpretation of attacker input (path traversal, SSRF, OAuth redirect, SSO discoveryUrl, request smuggling, deserialization, cache deception) → TRUE_POSITIVE blocked until exploit demonstrated end-to-end (data retrieved / callback received / state changed). Server-side validation gap alone = P5 defense-in-depth. Proxy-normalized trace = retry with `ccurl hosttest GET <url>` (mode sets `--path-as-is`) or raw TCP before verdict. Proxy normalization is tooling artifact, not security mitigation.
9. **Authenticated GUID-keyed IDOR demands a victim-identifier source.** Finding requires the attacker to supply another user's unguessable identifier (GUID/UUID, random token, opaque object id) while authenticating as themselves → TRUE_POSITIVE blocked until the finding documents a realistic source for a *victim's* identifier (leak in an app response / HATEOAS / shared link / referer / JS bundle, enumeration, or predictable generation). The attacker's own cookie/JWT supplies only their own id — authentication is not acquisition. No victim-identifier source = unsatisfiable precondition = P5 informational defense-in-depth, not reportable. Sequential/predictable ids and genuinely-leaked GUIDs are exempt. See vulnerability-rating R13.

## Cross-References

- [`poc-testing`](../poc-testing/SKILL.md) — confirm POC step via hosted payload; avoid assumption-based verdicts.
