---
name: vuln-probe
description: >
  Structured, behavior-driven vulnerability testing assistant for authorized penetration testing
  engagements. Use this skill whenever a security tester wants to: (1) determine if a specific
  parameter or endpoint is vulnerable, (2) identify probable attack vectors based on observed
  application behavior, (3) generate context-specific payloads derived from application responses
  rather than generic bypass lists, or (4) iteratively refine payloads based on server feedback.
  Trigger this skill for any workflow that follows the pattern: observe → probe → classify → attack
  → adapt. Works across XSS, SQLi, SSRF, SSTI, command injection, path traversal, XXE, IDOR, and
  business logic flaws. Always requires the user to confirm authorized scope before proceeding.
---

# Vuln-Probe: Behavior-Driven Vulnerability Testing Skill

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

A structured methodology for authorized penetration testers to move from observation → detection
→ attack vector classification → targeted payload generation → adaptive fuzzing — all derived from
*actual application behavior*, not generic wordlists.

---

## Scope & Authorization Gate

**Before any testing guidance is given, confirm:**
- The target is within the tester's authorized scope (bug bounty program, signed pentest agreement, or owned environment).
- The engagement type (black-box / grey-box / white-box).
- Any out-of-scope restrictions (e.g., no DoS, no production data exfil).

If scope is not confirmed, ask for it before proceeding. Frame all outputs as: *"Here is what you would test in an authorized engagement..."*

---

## Core Workflow

Follow this 5-phase loop. **Never skip Phase 1** — payload generation only begins after behavior is observed.

```
Phase 1: Baseline Observation
       ↓
Phase 2: Vulnerability Detection (is it injectable/controllable at all?)
       ↓
Phase 3: Attack Vector Classification (what class of vuln fits the behavior?)
       ↓
Phase 4: Initial Payload Set (minimal, class-specific probes)
       ↓
Phase 5: Adaptive Payload Refinement (new payloads derived from responses)
       ↑_____________________________↑  (loop until confirmed or ruled out)
```

---

## Phase 1: Baseline Observation

**Goal:** Understand how the application normally handles the parameter before any modification.

Collect and record:
- **Parameter location**: query string, POST body, JSON field, header, cookie, path segment
- **Data type hint**: numeric, string, boolean, base64, JWT, serialized object, UUID
- **Reflected in response?**: exact, partial, encoded, absent
- **Response behavior**: status code, response length, response time, error messages
- **Encoding/transformation**: URL-encoded, HTML-encoded, stripped, case-changed
- **Context of reflection**: HTML body, HTML attribute, JS string, JSON value, HTTP header value

Ask the tester to provide:
1. The raw request (with sensitive values redacted or fuzzed with `FUZZ` marker)
2. The raw baseline response
3. Any observable differences when the parameter is removed or empty

---

## Phase 2: Vulnerability Detection

**Goal:** Determine *if* the parameter has any meaningful influence over application behavior.

Use the observations from Phase 1 to answer:

| Question | What to look for |
|---|---|
| Does the value appear in the response? | Reflection = potential XSS/SSTI/header injection |
| Does changing the value change response length/time? | Data-driven = potential SQLi/IDOR/logic flaw |
| Does the value appear in an error message? | Stack trace, DB error, path disclosure |
| Does numeric/boundary input change behavior? | Type confusion, integer overflow, logic bypass |
| Does removing the parameter break functionality? | Parameter is processed server-side |

**Probe set for detection** (these are *canary* probes, not exploitation payloads):

```
Canary string (unique, harmless):   vuln0probe1check
Boundary probe:                     ' " < > {{ ${{
Numeric probe:                      -1, 0, 99999999
Boolean probe:                      true, false, 1, 0
Null/empty:                         (empty), null, undefined
```

Analyze response deltas, not just the response content. Look at:
- Response body length diff
- Status code change
- Time-to-response (blind indicators)
- Redirect behavior
- Set-Cookie changes

**Verdict after Phase 2:**
- ✅ **Controllable** — parameter influences response in a detectable way → proceed to Phase 3
- ❌ **Not controllable** — no observable influence → document and move to next parameter
- ⚠️ **Uncertain** — possible blind behavior → note and test with OOB/time-based in Phase 4

---

## Phase 3: Attack Vector Classification

**Goal:** Based on Phase 2 behavior, classify the most probable vulnerability class(es).

Read the behavioral fingerprints file for detailed classification trees:
→ See `references/attack-vector-classification.md`

**Quick classification guide:**

| Observed behavior | Primary vector(s) to classify |
|---|---|
| Value reflected in HTML body | XSS (reflected), SSTI |
| Value reflected in JS context | DOM XSS, JS injection |
| Value reflected in HTML attribute | Attribute injection, XSS |
| Value appears in SQL error | SQLi (error-based) |
| Response time spikes on `' OR SLEEP(5)--` | SQLi (blind/time-based) |
| Server-side URL fetch behavior | SSRF |
| File path in error or response | Path traversal, LFI |
| Value appears in server headers | Header injection, CRLF |
| Serialized data structure | Deserialization |
| Template syntax `{{7*7}}` evaluates | SSTI |
| Different content for different IDs | IDOR |
| Business rule bypassed by param change | Logic flaw |

**Output of Phase 3:** A ranked list of attack vectors (e.g., `[SQLi (error-based) > XSS > SSRF]`) with rationale tied to *observed behavior*, not assumption.

---

## Phase 4: Initial Payload Set

**Goal:** Generate a small, targeted set of *initial* payloads specific to the classified vector and the *application's observed context*.

**Rules for initial payload generation:**
1. Payloads must be derived from the context observed in Phase 1 (encoding, reflection point, data type).
2. Use the *minimum footprint* — prefer detection payloads over exploitation payloads at this stage.
3. Adapt to encoding: if the application URL-encodes `<`, generate payloads that use alternate encoding.
4. Generate no more than 5–8 initial payloads — quality over quantity.

For detailed payload templates per vector, see:
→ `references/payload-templates.md`

**Example — XSS in HTML attribute context:**
- Baseline: `<input value="FUZZ">` → value reflects raw
- Initial probes: `"`, `"><script>`, `" onmouseover="`, `" autofocus onfocus="`

**Example — SQLi in numeric parameter:**
- Baseline: `id=5` → returns row data
- Initial probes: `5'`, `5 AND 1=1`, `5 AND 1=2`, `5 AND SLEEP(3)--`, `5 ORDER BY 10--`

---

## Phase 5: Adaptive Payload Refinement

**Goal:** Analyze server responses to each probe and generate *new payloads derived from those responses* — not from a static list.

This is the core intelligence loop. For each response:

### 5a. Response Classification

Classify each probe's response as one of:
- **HIT** — behavior confirms vulnerability (error, reflection, time delay, logic change)
- **FILTERED** — input was received but modified/blocked in response (WAF, encoding, stripping)
- **BLIND** — no visible indicator but OOB or timing suggests processing
- **MISS** — no meaningful difference from baseline

### 5b. Derived Payload Rules

Based on response class:

**If FILTERED:**
- Identify *exactly what was filtered*: which character, keyword, or pattern was removed/encoded
- Generate bypass payloads that avoid the filtered component
- Examples:
  - `<script>` stripped → try `<img src=x onerror=>`, `<svg onload=>`, `<details open ontoggle=>`
  - `SELECT` blocked → try `SeLeCt`, `SEL/**/ECT`, `%53ELECT`
  - `../` stripped → try `....//`, `..%2F`, `%2e%2e%2f`

**If HIT:**
- Escalate to exploitation payload for the confirmed vector
- Adjust payload to extract useful proof: `alert(document.domain)`, `SLEEP(5)`, server-side callback

**If BLIND:**
- Move to OOB (Out-of-Band) techniques: DNS callback, Burp Collaborator URL
- Use time-based confirmation as secondary signal

**If MISS:**
- Re-examine Phase 1 observations — parameter may not be reflected server-side
- Consider alternate parameter locations (headers, cookies, hidden params)

### 5c. Payload Generation Output Format

For each new payload batch, output:

```
Vector: [SQLi time-based]
Trigger: SLEEP(3) in probe caused 3.1s delay vs 0.2s baseline
Context: numeric parameter, no quoting observed
Hypothesis: Unquoted numeric injection point, MySQL likely

Payloads (batch 2):
1. 5 AND SLEEP(5)--
2. 5; WAITFOR DELAY '0:0:5'--     (MSSQL variant, test for DB fingerprint)
3. 5 AND 1=(SELECT 1 FROM information_schema.tables LIMIT 1)--
4. 5 AND EXTRACTVALUE(1,CONCAT(0x7e,version()))--  (error-based escalation)

Rationale: Confirmed time-based; now fingerprint DB then extract via error-based if verbose errors exist.
```

---

## Engagement Documentation Anchors

After each phase, prompt the tester to record:
- **Phase 2:** "Parameter confirmed controllable / not controllable — document in finding log"
- **Phase 3:** "Attack vector classified as [X] based on [Y behavior] — attach request/response"
- **Phase 4:** "Initial probes sent — attach request/response pairs to finding"
- **Phase 5:** "Payload [X] triggered [Y response] — escalate and screenshot for PoC"

All PoC requests and payloads should be documented with:
1. Raw request (Burp Suite format preferred)
2. Raw response (relevant excerpt)
3. Payload used
4. Observable impact
5. Classification (CVSS/severity if applicable)

---

## What This Skill Does NOT Do

- Does not generate mass exploitation payloads, reverse shells, or weaponized code
- Does not assist with post-exploitation data exfiltration strategies
- Does not bypass WAFs on systems outside tester's scope
- Does not generate credential brute-force lists
- Does not assist with attacks on authentication systems unless scope is confirmed

For any of the above, escalate to the engagement lead and ensure written authorization.
