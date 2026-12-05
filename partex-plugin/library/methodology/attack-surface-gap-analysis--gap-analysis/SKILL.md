---
name: gap-analysis
description: "Compare Caido HTTP vs JS-declared endpoints (jxscout) → untested attack surface. Correlates api_path, fetch_url, xhr_url, graphql w/ Caido history → unhit endpoints. Use intelligence-analyst Pass 4. Output DISPATCH/ENRICH/GAPS."
tags: [methodology, intelligence]
---

# Gap Analysis — JS-Declared vs Caido-Observed

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

> "Most dangerous endpoints are ones you never tested. JavaScript knows they exist. Caido says you never hit them. That gap is your untested attack surface."

This skill compares two data sets:
- **Declared endpoints**: API routes, fetch calls, XHR targets, GraphQL ops found in JS by jxscout and javascript-analysis agent
- **Observed endpoints**: HTTP requests captured in Caido's proxy history

Difference — endpoints in JS but no corresponding Caido traffic — is untested attack surface. Endpoints app uses but no crawler, scanner, or manual tester has exercised through proxy.

---

## Caido HTTPQL Presets

Pre-imported preset aliases surface this skill's attack surface, detection signals, and exploitability markers in Caido HTTP history. See [references/caido-httpql-presets.md](references/caido-httpql-presets.md) for alias inventory. Query with `preset:"<alias>"` in Caido HTTPQL panel.

## DATA SOURCES

### Source 1: JavaScript Analysis Application Model (Primary)

**File:** `${user_config.workspace}/dossiers/<cluster-slug>/agent-notes/javascript-analysis/application-model.md`

Contains **API Endpoint -> Field Inventory** table produced by javascript-analysis agent:

```markdown
## API Endpoint → Field Inventory
| Endpoint | Method | Fields Sent by UI | UI Pages That Call It |
|----------|--------|-------------------|----------------------|
| PUT /api/v1/profile | PUT | name, email, phone, avatar | /settings/profile |
| POST /api/v1/quiz | POST | ailment_id, answers[], email | /onboarding (step 1) |
```

Also contains:
- **Intended Unauthenticated Flows** (routes without auth guards in JS routing)
- **Client-Side Gating** (admin routes hidden by UI but potentially accessible server-side)

### Source 2: Jxscout Match Data (Supplementary)

Query jxscout directly for endpoint-related match kinds:

```bash
# Check available match kinds first
jxscout-pro-v2 -c list-match-kinds --json

# Extract API paths
jxscout-pro-v2 -c get-matches --match-kind api_path --json

# Extract generic paths (filter for API-like paths)
jxscout-pro-v2 -c get-matches --match-kind path --json --value-include "/api/"

# Extract fetch/XHR targets (if match kind exists)
jxscout-pro-v2 -c get-matches --match-kind fetch_url --json
jxscout-pro-v2 -c get-matches --match-kind xhr_url --json

# Extract GraphQL operations
jxscout-pro-v2 -c get-matches --match-kind graphql --json
```

### Source 3: Caido HTTP History (Observed)

```bash
# All requests for the target host
npx -y tsx ${CLAUDE_PLUGIN_ROOT}/skills/caido-mode/caido-client.ts search 'req.host.eq:"TARGET"' --limit 500

# API-specific traffic
npx -y tsx ${CLAUDE_PLUGIN_ROOT}/skills/caido-mode/caido-client.ts search 'req.host.eq:"TARGET" AND req.path.cont:"/api/"' --limit 200
```

### Graceful Degradation

- `${user_config.workspace}/dossiers/<cluster-slug>/agent-notes/javascript-analysis/application-model.md` doesn't exist → fall back to jxscout matches only
- jxscout project doesn't exist at `${user_config.workspace}/jxscout/` → skip gap-analysis entirely — no JS data to compare
- Both sources unavailable → report as GAP: "No JavaScript analysis data available — JS-declared attack surface is unknown"

---

## METHODOLOGY

### Step 1: Extract Declared Endpoints

1. Read javascript-analysis application-model.md if exists
2. Parse API Endpoint -> Field Inventory table — extract each endpoint path and method
3. Query jxscout for `api_path`, `path` (filtered for `/api/`), `fetch_url`, `xhr_url`, `graphql` match kinds
4. Deduplicate all paths
5. **Normalize** each path:
   - Strip query params (`/api/users?page=1` -> `/api/users`)
   - Collapse numeric path segments (`/api/users/123` -> `/api/users/{id}`)
   - Collapse UUID segments (`/api/users/a1b2c3d4-...` -> `/api/users/{id}`)
   - Collapse slug-like segments if clearly dynamic (`/api/posts/my-first-post` -> keep as-is unless pattern suggests dynamic)
   - Preserve version prefixes (`/api/v1/`, `/api/v2/`)
   - Lowercase the path

**Output:** Set of normalized declared endpoints with metadata: `{ path, method, fields, source_file, ui_pages }`

### Step 2: Extract Observed Endpoints

1. Query Caido for all requests to target host
2. Extract unique method + path combinations from search results
3. Apply same normalization rules as Step 1

**Output:** Set of normalized observed endpoints: `{ path, method }`

### Step 3: Compute Gap

Set difference: **declared** minus **observed**.

For each unhit endpoint, record:
- **Path**: Normalized endpoint path
- **Method**: HTTP method if known from JS (GET/POST/PUT/DELETE/PATCH), or "UNKNOWN"
- **Source**: Which JS file or jxscout match produced this endpoint
- **Fields**: Associated request fields from field inventory (if available)
- **UI Pages**: Which UI pages reference this endpoint (if available)
- **Client-Side Gating**: If JS routing shows role check before this route

Also ID **partially observed** endpoints: paths in Caido but with different methods than JS declares (e.g., JS shows POST but only GET observed).

### Step 4: Priority Scoring

Apply cumulative scoring to each gap endpoint:

| Indicator | Score | Pattern Examples |
|-----------|-------|-----------------|
| **Admin/management path** | +5 | `/admin`, `/manage`, `/internal`, `/dashboard/admin`, `/backoffice`, `/ops` |
| **Auth-related path** | +4 | `/auth`, `/login`, `/oauth`, `/token`, `/password`, `/mfa`, `/session`, `/verify` |
| **Payment/financial path** | +4 | `/payment`, `/billing`, `/charge`, `/refund`, `/subscription`, `/invoice`, `/balance` |
| **File handling path** | +3 | `/upload`, `/export`, `/download`, `/import`, `/file`, `/attachment`, `/media` |
| **Data export/bulk path** | +3 | `/export`, `/dump`, `/backup`, `/csv`, `/report`, `/bulk`, `/batch` |
| **User data path** | +2 | `/users`, `/profile`, `/account`, `/settings`, `/preferences`, `/me` |
| **State-changing method** | +2 | POST, PUT, DELETE, PATCH |
| **GraphQL endpoint** | +2 | Any graphql match kind |
| **Has field inventory** | +1 | Fields known from JS analysis |
| **Client-side gated** | +1 | JS route guard checks role before rendering |

Sort by descending score.

### Step 5: Output

Format results into DISPATCH/ENRICH/GAPS structure:

**Score >= 4 -> DISPATCH hypothesis:**
```
| # | Hypothesis | Evidence Summary | Caido Request IDs | Recommended Specialist | Priority | Source |
| 1 | Unhit admin endpoint: POST /api/admin/users | Declared in admin.js, client-side role guard, never hit in Caido | N/A (unhit) | broken-access-control | P2 | GAP |
```

For each DISPATCH hypothesis, include detailed entry:
```
**GAP-1: Unhit endpoint POST /api/admin/users (score: 7)**
- Declared in: admin-bundle.js via jxscout api_path match
- Fields from JS: username, email, role, permissions
- Client-side gating: route guard checks `user.role === 'admin'`
- Why it matters: Admin endpoint with state-changing method, never tested — server-side auth may be absent
- Recommended specialist: broken-access-control
- Test approach: Send POST as low-privilege user to check for missing function-level authorization
```

**Score 2-3 -> GAP (logged for future sessions):**
```
| Surface Description | Why Not Detected | Suggested Action |
| GET /api/users/preferences | No crawl traffic reached this endpoint | Include in next recon-crawler run |
```

**Observed endpoints with new field context from JS -> ENRICH signal:**
```
| Passive Finding ID | Additional Context From Gap Analysis |
| N/A (enrichment) | POST /api/profile sends fields [name, email, phone, avatar, birthday, address] per JS — but only [name, email] were observed in Caido. Fields [phone, avatar, birthday, address] are potential hidden parameters for mass assignment testing. |
```

---

## EXPLOITATION DECISION TREE

| Observation | Action | Reference |
|-------------|--------|-----------|
| JS declares endpoint not seen in Caido at all | DISPATCH: unhit surface, needs active probing | [gap-analysis-overview.md](references/gap-analysis-overview.md) |
| JS declares fields not seen in observed request bodies | ENRICH: potential mass assignment / hidden params | [js-endpoint-extraction.md](references/js-endpoint-extraction.md) |
| JS declares admin routes with client-side gating | DISPATCH: BFLA candidate — server auth may be absent | [hidden-endpoint-patterns.md](references/hidden-endpoint-patterns.md) |
| jxscout graphql match not in Caido | DISPATCH: untested GraphQL operations | [gap-analysis-overview.md](references/gap-analysis-overview.md) |
| JS routing shows unauthenticated flow to sensitive endpoint | DISPATCH: auth bypass candidate | [hidden-endpoint-patterns.md](references/hidden-endpoint-patterns.md) |
| JS declares multiple API versions but only one observed | DISPATCH: legacy API may lack security controls | [hidden-endpoint-patterns.md](references/hidden-endpoint-patterns.md) |
| Endpoint partially observed (different method than JS declares) | ENRICH: test the declared method specifically | [js-endpoint-extraction.md](references/js-endpoint-extraction.md) |

## FALSE POSITIVE CONSIDERATIONS

Not every gap exploitable:
- **Feature-flagged endpoints**: JS may contain code for unreleased features. Endpoint may not exist server-side.
- **Deprecated endpoints**: JS bundles may reference old API versions removed.
- **Role-restricted endpoints**: Some endpoints only reachable by specific user roles not available to tester.
- **Build artifacts**: Minified JS may contain endpoint references from dev/staging environments.

Cross-reference client-side gating patterns from JS analysis application model. If route guard checks for role tester doesn't have, endpoint still worth testing (BFLA candidate) but should be noted as role-restricted.

---

## TECHNIQUE REFERENCE INDEX

| Reference | Covers |
|-----------|--------|
| [gap-analysis-overview.md](references/gap-analysis-overview.md) | Core concept, worked example, set difference methodology |
| [js-endpoint-extraction.md](references/js-endpoint-extraction.md) | Parsing JS analysis output, jxscout match queries, path normalization |
| [priority-scoring-framework.md](references/priority-scoring-framework.md) | Detailed scoring rubric with real-world examples |
| [hidden-endpoint-patterns.md](references/hidden-endpoint-patterns.md) | Exploiting unhit admin/auth/internal/legacy endpoints |

## RELATED SKILLS AND AGENTS

These skills and agent definitions document tools and data sources gap-analysis depends on. Load or reference as needed:

| Skill / Agent | Path | Relationship |
|---------------|------|-------------|
| **jxscout-static-analysis** | `${CLAUDE_PLUGIN_ROOT}/skills/jxscout-static-analysis/SKILL.md` | Authoritative reference for `get-matches`, `list-match-kinds`, and all 20+ match kinds. Use this for jxscout CLI syntax. |
| **jxscout-findings** | `${CLAUDE_PLUGIN_ROOT}/skills/jxscout-findings/SKILL.md` | Triage and classification of jxscout findings (EXPLOIT/INVESTIGATE/NOTE/FALSE POSITIVE). Cross-reference when assessing gap priority. |
| **jxscout-relationships** | `${CLAUDE_PLUGIN_ROOT}/skills/jxscout-relationships/SKILL.md` | JS file relationship mapping and lazy-loaded chunk discovery. Helps identify which JS bundles contain endpoint declarations. |
| **javascript-analysis** (agent) | `~/.claude/agents/javascript-analysis/javascript-analysis.md` | The agent that produces the Application Model at `${user_config.workspace}/dossiers/<cluster-slug>/agent-notes/javascript-analysis/application-model.md`. Defines the API Endpoint -> Field Inventory table format this skill parses. |
| **caido-mode** | `${CLAUDE_PLUGIN_ROOT}/skills/caido-mode/SKILL.md` | `caido-client.ts` command reference for `search`, `get`, HTTPQL syntax. Required for Caido HTTP History queries. |

## CAIDO HTTPQL PRESETS

| Preset | Purpose |
|--------|---------|
| `gap-surface-api` | Surface all API traffic for gap comparison |
| `gap-surface-auth-admin` | Check auth + admin path coverage |
