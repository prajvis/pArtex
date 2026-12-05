# Vendor-Specific WAF Bypasses

## Cloudflare

**Detection**: `cf-ray` header, `__cfduid`/`__cf_bm` cookies, "Attention Required!" page, "challenge-platform" in response.

**Inspection Limits**: ~128KB body (free tier).

**Top Bypasses**:
1. Body padding >128KB — most reliable for free/pro
2. Unicode normalization: `＜script＞alert(1)＜/script＞`
3. Chunked TE with payload split across chunks
4. `Content-Type: multipart/form-data` instead of `application/json`
5. `%0A` newline injection in headers

**SQLi**: `/*!50000UNION*/+/*!50000SELECT*/` versioned comments often bypass.
**XSS**: `<svg/onload=alert(1)>`, `<details/open/ontoggle=alert(1)>`, `String.fromCharCode()` for strings.

---

## AWS WAF

**Detection**: `x-amzn-RequestId` header, AWS-formatted 403.

**Inspection Limits**: 8KB default (lowest among major cloud WAFs); configurable 16/32/64KB.

**Top Bypasses**:
1. Body padding >8KB — extremely effective
2. Rule group specificity — bypass one group, others may not fire
3. Case randomization: `sElEcT` — managed rules often match exact case
4. Deep JSON nesting — exceeds parsing limits
5. Request body field exclusions — inject in unlisted fields

Check actual limit by testing padding sizes (8/16/32/64KB).

---

## Akamai (Kona Site Defender)

**Detection**: `AkamaiGHost` header, `Reference #XX.XXXXXXXX.XXXXXXXXXX.XXXXXXXX` in error page.

**Top Bypasses**:
1. Chunked TE with small chunk sizes
2. Content-Type: JSON → form-encoded → XML
3. HPP: duplicate params, benign first value
4. `Transfer-Encoding: chunked, identity` double encoding
5. `Content-Type: application/x-www-form-urlencoded; charset=ibm037`

---

## Imperva / Incapsula

**Detection**: `incap_ses_*` cookies, `visid_incap_*` cookies, `_Incapsula_Resource` path.

**Top Bypasses**:
1. Double URL encoding: `%2527` for `'`, `%253C` for `<`
2. HPP with comma-separated values (Imperva checks first value only)
3. Inline comment: `SE/**/LECT`, `UN/**/ION`
4. Null byte: `%00` before payload
5. Body padding >64KB (Cloud) / >128KB (SecureSphere)

---

## F5 BIG-IP ASM

**Detection**: `TS` cookies (`TS01xxxxxx`), `BigIP`/`BIGipServer` in headers, `F5` in errors.

**Top Bypasses**:
1. Chunked TE — F5 has historically had reassembly issues
2. `X-HTTP-Method-Override`
3. `charset=utf-7` or `charset=ibm037`
4. CRLF request splitting in headers
5. Deep JSON nesting

---

## ModSecurity + OWASP CRS

**Detection**: `ModSecurity` in errors, `Mod_Security`/`NOYB` in headers.

| PL | Focus | Common Bypasses |
|----|-------|----------------|
| 1 | Basic | Case randomization, comments |
| 2 | SQLi/XSS | Double encoding, UTF-8, alt event handlers |
| 3 | Aggressive | Chunked TE, body padding, Content-Type manipulation |
| 4 | Maximum | Body padding usually only reliable bypass |

**CRS Rules**:
- Rule 942100 (SQLi): `CASE WHEN ... THEN ... END` bypasses `UNION SELECT`
- Rule 941100 (XSS): `<svg><animate onbegin=alert(1)>` or `<math><mi><table><mglyph><svg><mtext><style><img src onerror=alert(1)>`
- Anomaly scoring: minimal single-keyword payloads stay below threshold

---

## Azure WAF (App Gateway / Front Door)

**Detection**: `x-ms-*` headers, `Microsoft-Azure-Application-Gateway` in headers.
**Limit**: 128KB default body inspection.

**Top Bypasses**:
1. Body padding >128KB
2. URL encoding + Unicode normalization chains
3. CRLF header injection
4. Custom rule regex gaps
5. `Content-Type: application/xml` when endpoint expects JSON (.NET backends accept both)

---

## Barracuda WAF

**Detection**: `barra_counter_session` cookie, "Barracuda" in errors.

**Top Bypasses**: Double URL encoding, null byte (`%00`), body padding >64KB, HPP with same-field different-name params, `%252e%252e%252f` path traversal.

---

## Sucuri WAF

**Detection**: `x-sucuri-id` header, "Access Denied - Sucuri Website Firewall" page.

**Top Bypasses**: Case randomization (rulesets case-sensitive), hex/Unicode entities, uncommon HTML tags/event handlers, `Content-Type: text/plain` (skips body inspection).

---

## FortiWeb / NetScaler / General

- **FortiWeb**: Content-Type swap, HPP second-occurrence, chunked TE, Unicode normalization.
- **Citrix NetScaler**: Body padding, URL encoding variations, method override, charset tricks.

---

## Unknown Vendor Strategy

1. Body padding 256KB (Tier 1 — works against most cloud WAFs)
2. Double URL encoding (most universal encoding bypass)
3. Case randomization + inline comments (catches rule-based WAFs)
4. Content-Type swap (exposes single-type inspection)
5. Chunked TE (catches reassembly bugs)
6. Combinations: body padding + double encoding; chunked TE + case randomization
