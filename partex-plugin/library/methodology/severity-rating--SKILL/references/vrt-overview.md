# Bugcrowd Vulnerability Rating Taxonomy (VRT) — Overview

## What Is VRT?

Bugcrowd VRT = industry-standard classification mapping vulnerability classes to priority (P1–P5). Reflects what bug bounty programs pay for based on demonstrated impact — not theoretical maximum.

OpenHunt uses VRT as **universal baseline** across ALL platforms (Bugcrowd, HackerOne, Intigriti, YesWeHack, VDPs). Consistent evidence-based starting point preventing severity inflation.

## Taxonomy Structure

```
Category → Subcategory → Variant → Priority (P1–P5 or Varies)
```

**Example:**
```
Cross-Site Scripting (XSS)
  → Stored
    → Non-Privileged User to Anyone  → P2
    → Privileged User to No Privilege Elevation  → P4
    → Self  → P5
```

Some subcategories have direct priority (no variants):
```
Broken Authentication and Session Management
  → Authentication Bypass  → P1
```

## Priority Definitions

| Priority | Label | Definition | Impact Threshold |
|---|---|---|---|
| **P1** | Critical | Direct, immediate compromise of C/I/A. No/minimal user interaction. | Full data breach, RCE, auth bypass, ATO at scale, unauthorized fund transfer |
| **P2** | High | Significant compromise, minimal prerequisites. | Stored XSS to any user, application-wide CSRF, SSRF to internal high-value, OAuth ATO |
| **P3** | Medium | Real impact with constraints — limited scope, specific conditions, or non-critical functions. | Reflected XSS (non-self), IDOR view sensitive data (iterable), subdomain takeover, 2FA bypass |
| **P4** | Low | Valid weakness, limited exploitation potential. Complex preconditions, low-sensitivity data, narrow scope. | IDOR (GUID/UUID), clickjacking sensitive action, open redirect (GET), basic SSTI |
| **P5** | Informational | Configuration weakness or theoretical issue. No demonstrated exploitation. May contribute as chain component. | Missing security headers, self-XSS, banner disclosure, CSRF on logout, CSV injection |

## Handling "Varies" Entries

~20% of VRT entries have no fixed priority ("Varies"). Includes: Race Condition, Path Traversal, Cache Poisoning, CORS, HTTP Request Smuggling, SSL Attacks, Privilege Escalation, Software Package Takeover, many blockchain/DeFi entries.

**For "Varies":**
1. Don't default high — primary inflation vector
2. Severity from **demonstrated impact**, not vuln class name
3. Map demonstrated impact → closest fixed-priority VRT entry
4. Document mapping: "Race condition demonstrated → fund duplication → maps to P1 (comparable to unauthorized fund transfer)"

| Vulnerability | Demonstrated Impact | Maps To | Priority |
|---|---|---|---|
| Race condition | Duplicate $10 coupon | Limited financial impact | P4 |
| Race condition | Transfer funds between accounts | Unauthorized fund transfer | P1 |
| Path traversal | Read /etc/passwd | Local file read | P1 (File Inclusion > Local) |
| Path traversal | Read non-sensitive config | Non-sensitive data exposure | P5 |
| CORS | Read authenticated API responses cross-origin | Data exfiltration | P2–P3 |
| CORS | Reflect arbitrary Origin with no cookies | No impact | Not reportable |

## Platform Mapping

| VRT Priority | Bugcrowd | HackerOne | Intigriti | CVSS Range (approx.) |
|---|---|---|---|---|
| P1 | P1 — Critical | Critical | Exceptional/Critical | 9.0–10.0 |
| P2 | P2 — Severe | High | High | 7.0–8.9 |
| P3 | P3 — Moderate | Medium | Medium | 4.0–6.9 |
| P4 | P4 — Low | Low | Low | 0.1–3.9 |
| P5 | P5 — Informational | None (do not submit) | None (do not submit) | N/A |

HackerOne + Intigriti have no P5 equivalent — don't submit P5 unless chained with higher-impact vuln. CVSS ranges approximate, not deterministic. Program-specific scales override above; check program policy.

## When to Consult Full Taxonomy

- Exact VRT priority for specific vuln → `references/vrt-taxonomy.md`
- Programmatic processing → `vulnerability-rating-taxonomy.json` at repo root
