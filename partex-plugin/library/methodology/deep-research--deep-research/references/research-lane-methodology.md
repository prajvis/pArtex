# Research Lane Methodology

## Query Templates Per Lane

### Lane 1: Exploit Intelligence

**Primary queries:**
```
"[TECHNOLOGY] CVE exploit"
"[TECHNOLOGY] security vulnerability"
"[TECHNOLOGY] [VERSION] exploit proof of concept"
```

**Secondary queries:**
```
site:exploit-db.com "[TECHNOLOGY]"
site:github.com nuclei-templates "[TECHNOLOGY]"
"[TECHNOLOGY]" metasploit module
"[TECHNOLOGY]" security advisory [YEAR]
```

**What to extract:**
- CVE ID, CVSS score, affected version range
- PoC availability and location (GitHub, exploit-db)
- Patch version (is target version still vulnerable?)
- Exploit complexity (authenticated vs unauthenticated, network vs local)

### Lane 2: RFC & Specification

**Primary queries:**
```
"[PROTOCOL] RFC edge cases security"
"[TECHNOLOGY] [PROTOCOL] implementation pitfalls"
"[PROTOCOL] MUST requirements commonly violated"
```

**Secondary queries:**
```
"[TECHNOLOGY] [PROTOCOL] non-compliant"
RFC [NUMBER] security considerations
"[TECHNOLOGY]" "spec violation" OR "non-compliant" OR "deviation"
```

**What to extract:**
- Specific RFC section numbers with MUST/SHOULD requirements
- Common implementation shortcuts
- Optional security features deployments commonly omit
- Test case: what does compliant implementation do vs non-compliant one

### Lane 3: Vendor Documentation

**Primary queries:**
```
"[TECHNOLOGY] documentation API reference"
"[TECHNOLOGY] security hardening guide"
"[TECHNOLOGY] default configuration"
"[TECHNOLOGY] admin endpoints"
```

**Secondary queries:**
```
site:[vendor-domain] "[TECHNOLOGY]" security
"[TECHNOLOGY]" changelog security fix [YEAR]
"[TECHNOLOGY]" architecture diagram
"[TECHNOLOGY]" webhook OR plugin OR extension API
```

**What to extract:**
- Complete list of documented API endpoints (admin, config, health, debug)
- Default values for security-relevant settings
- Hardening guide recommendations (each = default-insecure behavior)
- Changelog entries mentioning "security fix" or "vulnerability"

### Lane 4: Prior Disclosures

**Primary queries:**
```
site:hackerone.com "[TECHNOLOGY]" disclosed
"[TECHNOLOGY]" bug bounty writeup
"[TECHNOLOGY]" vulnerability disclosure blog
"[TECHNOLOGY]" security research [YEAR]
```

**Secondary queries:**
```
"[TECHNOLOGY]" DEF CON OR "Black Hat" OR BSides
"[TECHNOLOGY]" IDOR OR "access control" OR "auth bypass"
"[TECHNOLOGY]" responsible disclosure
```

**What to extract:**
- Attack pattern used (not vulnerability class)
- Specific endpoint/feature targeted
- Bounty amount (indicates severity and program maturity)
- Whether fix was complete (incomplete patches = retestable surface)
- Recurring patterns

### Lane 5: Architecture & Internals

**Primary queries:**
```
"[TECHNOLOGY]" architecture OR "system design" OR "data flow"
site:github.com "[TECHNOLOGY]" source code
"[TECHNOLOGY]" database schema OR "data model"
"[TECHNOLOGY]" plugin OR extension OR webhook architecture
```

**Secondary queries:**
```
"[TECHNOLOGY]" trust boundary OR "service mesh"
"[TECHNOLOGY]" dependency OR "package.json" OR "pom.xml" OR "go.mod"
"[TECHNOLOGY]" internal API OR "admin API" OR "management endpoint"
```

**What to extract:**
- Component diagram (what talks to what)
- Trust boundaries (where one component trusts another's output)
- Extension points (plugin hooks, webhooks, custom script execution)
- Dependency list (known-vulnerable transitive dependencies)
- Default database schema

## Handling Research Failures

| Failure Mode | Response |
|-------------|----------|
| Lane returns nothing | Note gap explicitly — "No CVEs found" is useful intelligence |
| Lane returns only old results (>2 years) | Flag staleness risk |
| Lane returns conflicting information | Include both with sources |
| Lane returns irrelevant results | Discard and note what was searched |
| Lane times out (>3 min) | Proceed without it — note which lane is missing |

## Source Credibility Ranking

| Source | Credibility | Why |
|--------|------------|-----|
| CVE database (NVD, MITRE) | Highest | Verified, assigned, tracked |
| Vendor security advisory | High | First-party acknowledgment |
| RFC specification | High | Authoritative standard |
| HackerOne/Bugcrowd disclosed report | High | Verified by triage team |
| Peer-reviewed security research | High | Academic rigor |
| Conference talk (DEF CON, Black Hat) | Medium-High | Peer-vetted, but may be incomplete |
| Security blog with PoC | Medium | Verifiable but may be incorrect |
| Forum/Reddit/Twitter discussion | Low-Medium | Anecdotal, may be wrong |
| AI-generated summary without sources | Lowest | Do NOT include without verification |
