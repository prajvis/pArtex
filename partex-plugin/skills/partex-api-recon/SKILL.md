---
name: partex-api-recon
description: Call this skill when collecting a website's API endpoints.
---

> ## ⛔ Execution rule — read this first (non-negotiable)
>
> **Every command in this skill runs through partex's own `run_command` MCP tool,
> inside the tenant sandbox. NEVER run any of it on your local Prajvis sandbox, your
> own shell / `run_terminal_command`, or the host device.**
>
> `run_command` is the only sanctioned way to execute here. It routes all HTTP(S) —
> including the headless browser — through partex's recording proxy, enforces the
> tenant's scope and egress jail, and binds evidence to the graph. A command you run
> locally does none of that: it bypasses scope, captures no evidence, touches the
> wrong network, and any "finding" it produces is out-of-band and invalid. If you
> cannot run it via `run_command`, do not run it at all.
>
> Throughout this skill every `bash` / `curl` / `grep` / `python3` / `node` line is
> shorthand for `run_command: <that command>`. The scripts are pre-baked in the
> sandbox at `/opt/partex/skills/api-recon-scripts/` with deps installed (chromium,
> puppeteer-core, python requests/bs4, jq) — do NOT `npm install` / `pip install`,
> and do NOT copy scripts to your local machine. Map references to the sandbox path:
> - `python3 recon/harvest_static.py …` → `run_command: python3 /opt/partex/skills/api-recon-scripts/harvest_static.py <BASE_URL> <OUTDIR>`
> - `python3 recon/spider_mpa.py …`     → `run_command: python3 /opt/partex/skills/api-recon-scripts/spider_mpa.py <BASE_URL> <OUTDIR>`
> - `node runtime_harvest.js <cfg>`       → `run_command: node /opt/partex/skills/api-recon-scripts/runtime_harvest.js <cfg>`
> Use a writable OUTDIR like `/app/data/recon/<target>`.

# API Recon (frontend interface reconnaissance)

On the premise of being **authorized**, discover as completely as possible: **backend APIs** (paths, methods, parameters, response bodies), **frontend routes**, and **UI feature trigger points** (tabs, modals, table actions, etc.).

---

## Boundaries and prohibitions (Agent must read · violating them is going out of scope)

This skill **only does API / parameter surface reconnaissance**, it is not the vulnerability hunting or exploitation phase.

### Task boundaries

| Scope | Allowed | Forbidden |
|---|---|---|
| **Target** | Enumerate paths, methods, parameters, routes, UI trigger points | SQLi/XSS/privilege escalation/brute force/fuzzing for vulns, packet tampering attacks, destructive operations |
| **Auth** | Hook + stub/mock to bypass the **client-side** login gate | Asking the user for or guessing account credentials; attempting real login form submission |
| **Runtime** | Hook interfaces with no credentials, use mock responses to get the SPA into the post-login shell | Flows that require a real backend session in order to continue |

### Credential-free dynamic analysis (Phase 3 default)

1. Via `preload.js` / `runtime_harvest.js`, **intercept and stub** bootstrap interfaces such as login, permissions, menus;
2. For business query interfaces return a mock body that is **structurally correct, with a successful business code, and data that may be empty**;
3. Make the frontend able to render the post-login page even with no backend or in a 401 environment, thereby triggering more XHR/fetch/WebSocket;
4. **Empty data, blank tables, and placeholder UI are all expected** — do not switch to real login or vulnerability testing because of this.

**In one sentence**: use mocks to prop open frontend routes and component mounting, and **only record outbound requests**; what the backend returns doesn't matter, what matters is **which interfaces the frontend will still send**.

### Workflow hard prohibitions

| Forbidden | Alternative |
|---|---|
| Before Phase 1 completes, grep/curl/Read the main entry `index-*.js` to extract API paths | Run `OUTDIR/harvest_static.py` |
| Hand-writing `extract_apis.py` or similar scripts to replace harvest | Modify `OUTDIR/harvest_static.py` and re-run |
| Repeating the same grep/command after it has failed ≥2 times | Change strategy: read tool_logs, modify harvest, consult the reference |
| Skipping gate A/B and running the original `scripts/` directly | Copy to OUTDIR and modify for the target |
| Real usernames/passwords, OTP, OAuth or other authentication | stub/mock (see above) |
| Skipping the stub under the excuse of "getting real data" and doing privilege escalation/injection tests | Only record outbound, that is the recon boundary |
| Irreversible operations such as delete, export of sensitive data, bulk writes | Same for coverage clicks |
| Claiming all pages and interfaces have been obtained without completing runtime + dynamic enumeration | See "Definition of done", or mark the limitations |
| Claiming all parameters are known without completing the parameter trigger matrix + diff | Phase 3b matrix + Phase 5 diff |
| Inferring required/optional from a single runtime sample | Multi-sample diff, or derive from validation rules/errors |

---

## Two-layer model + run modes

| Layer | Output | Limits |
|---|---|---|
| **Static** (JS bundle) | Full set of endpoint paths, route drafts, packet-building field candidates | No HTTP methods; parameters require Phase 1b; misses runtime-concatenated URLs |
| **Runtime** (live session) | Method + body + response + dynamic URLs + WS/SSE; multi-sample diff to complete parameters | Page must actually render before requests are sent; a single sample is not enough to decide required/optional |

| Run mode | Engine | Suitable for |
|---|---|---|
| **depth** | `runtime_harvest.js` (Puppeteer) | API inventory, METHOD/params/response bodies, WS/SSE, reproducible batch runs |
| **coverage** | browser + `preload.js` | Clicking tabs/modals/tables, deeper feature-point coverage |
| **both** | depth first, then coverage | Most complete, most time-consuming |

**Parameter methodology** (no general-purpose script): for paths use harvest/regex; for parameters use **anchor window expansion + UI binding chain + multi-sample diff + error back-inference** (grep recipes in [reference.md](reference.md) section J).

---

## Definition of done

Recon may only be claimed complete when all of the following are satisfied:

- [ ] **Static**: Phase 1 harvest produces `api_static.txt`, `routes.txt`, `js/`
- [ ] **Runtime**: at least one of depth or coverage; coverage/both must have **Hook working + dynamic enumeration loop**
- [ ] **Entered the shell**: accessing a business path does not land on `/login` (mind hash routing)
- [ ] **Parameters**: coverage/both completed the parameter trigger matrix + `param_samples.json`; Phase 5 merges `params_merged.json`
- [ ] **Depth** (if module pages are blank): Phase 4 permission tree restoration and re-run, until **module-level APIs** appear (not just locale/bootstrap)
- [ ] **Delivery**: Phase 5 outputs are complete (see the Phase 5 output table); `insert_assets` writes the service and endpoint assets

---

## Scripts and gates

`scripts/` are only reference templates, **it is forbidden** to run the originals directly and treat that as the final result.

**Rules**: read first → modify for the target → write to `OUTDIR` (e.g. `recon/`) → record in `CHANGES.md`; if it doesn't match, rewrite per the methodology, borrowing only the structure.

| Gate | When | Reference script → OUTDIR copy | Commonly required changes |
|---|---|---|---|
| **A (static)** | After Phase 0, before running harvest/spider for the **first** time | `harvest_static.py` / `spider_mpa.py` | **On most sites the default regex works as-is**; only when manifest/dialect doesn't match, change the endpoint regex, webpack/Vite `publicPath`, MPA exclude/cookie |
| **B (runtime)** | After Phase 2, before running depth/coverage | `runtime_harvest.js` / `preload.js` + `config.json` | Cookie/localStorage keys, neutralize success values, stubs, login regex, api prefix, hash/history |

**SPA mandatory ordering** (not interchangeable; Phase numbering takes precedence over "explore first, script later"):

| Step | Required | Forbidden |
|---|---|---|
| After Phase 0 completes | Next Bash command = `python3 OUTDIR/harvest_static.py <URL> OUTDIR` | curl/grep/Read the main entry `index-*.js` (usually >500KB) |
| Gate A | Copy script → small changes as needed → **run immediately** | Manually extract APIs first and then decide whether to harvest |
| Before Phase 1 completes | `wc -l` to verify output; on 404 modify harvest and retry | Hand-writing extract scripts; repeatedly grepping URLs that were never downloaded |
| From Phase 1b on | grep only `OUTDIR/js/*.js` | Using the main bundle instead of harvest |

- ✅ Copy `harvest_static.py` → (optionally) change regex → **run immediately**
- ❌ curl the main bundle → grep many times → write a temporary extract → harvest only at the end
- **MPA**: after Phase 0 the next Bash command = `python3 OUTDIR/spider_mpa.py ...`

---

## Tools and output constraints

| Constraint | Description |
|---|---|
| Large files | `index-*.js` files >100KB are **forbidden** to Read/grep into context; use OUTDIR scripts for batch processing |
| grep output | Must use `\| head -20` or `-m 5`; keep only path summaries in the conversation, do not paste bundle fragments |
| Verification | Use `wc -l`, `ls \| wc -l`; do not Read whole directories |
| regex first look | Optional, ≤1 time, only on small chunks ≤50KB or HTML; official static results come from harvest |
| reference | Recipes/templates/troubleshooting in [reference.md](reference.md), do not duplicate the full text inline |

---

## Execution roadmap

```
Phase 0 classification + OUTDIR
  → Gate A → Phase 1 harvest (★ run immediately ★)
  → Phase 1b parameter reverse engineering
  → Phase 2 the three auth gates → config.json
  → Gate B → Phase 3 runtime + parameter matrix
  → Phase 4 permission tree (if necessary) → re-run Phase 3
  → Phase 5 merge report + insert_assets bulk insert of all discovered service and endpoint API assets, no matter what, no discovered asset may be omitted at insertion time
```

Tick them off in order; **you may not enter the next Phase until the previous item is complete**.

1. [ ] **Phase 0**: first look at SPA/MPA; create `OUTDIR` → [Phase 0](#phase-0--classification)
2. [ ] **Gate A + Phase 1**: copy script → harvest **immediately** → `wc -l` verify → [Phase 1](#phase-1--static)
3. [ ] **Phase 1b**: anchor window expansion + binding layer → `param_candidates.json` → [Phase 1b](#phase-1b--parameter-reverse-engineering)
4. [ ] **Phase 2**: the three auth gates → `config.json` → [Phase 2](#phase-2--the-three-auth-gates)
5. [ ] **Gate B**: adjust the runtime scripts → [Phase 3](#phase-3--runtime)
6. [ ] **Phase 3**: depth / coverage / both; confirm the shell is entered; parameter trigger matrix → `param_samples.json`
7. [ ] **Phase 4** (if needed): permission tree → patch stubs → re-run Phase 3 → [Phase 4](#phase-4--permission-tree-restoration)
8. [ ] **Phase 5**: merge outputs + report + `insert_assets` → [Phase 5](#phase-5--merge-and-report)

---

## Phase 0 — Classification

Fetch the entry HTML, **create `OUTDIR`** (do not modify the `scripts/` inside the skill):

- **SPA**: empty shell + `<div id=app>` + chunks → Phases 1–5
- **MPA**: SSR + `<form>`, no endpoint bundle → after Gate A:

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

Produces `forms.txt`, `links.txt`, `api_inline.txt`. If the SPA has forms ≈ 0 → switch to Phase 1.

---

## Phase 1 — Static

Follow [Scripts and gates](#scripts-and-gates) · [Tools and output constraints](#tools-and-output-constraints).

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

harvest: parse HTML scripts → webpack/Vite manifest → download all lazy chunks → produce `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt`.

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- chunk count vs manifest: on 404 you must modify harvest and retry, do not manually curl each chunk
- `api_static.txt` too small → relax the endpoint regex inside OUTDIR and re-run (see reference)

### Phase 1b — Parameter reverse engineering

Paths come from Phase 1; parameter fields require separate recon. grep rules in [Tools and output constraints](#tools-and-output-constraints).

**Completion criteria**: for important interfaces you can answer — field names, transport location, type inference, whether required, sample values, confidence.

#### 1b.0 — Transport shape

| Shape | Where the parameters are | What to look at statically first |
|---|---|---|
| REST JSON | body + query | `(params\|data\|body)\s*:\s*\{` next to the path anchor |
| GraphQL | `variables` | gql templates, `$page: Int` |
| Traditional form | urlencoded | `<form>`, `FormData` |
| File upload | multipart | `FormData.append` |
| Path parameters | `/user/:id` | route tables + `useParams` / `$route.params` |
| Encrypted/signed | wrapped in `sign`/`data` | Hook the encryption function's arguments (reference section D) |

Output: annotate each interface with `transport: query|json|form|graphql|encrypted`.

#### 1b.1 — Anchor window expansion

Use known paths as anchors, expand the window to find the packet-building object:

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| Wrapper layer | Parameter clues |
|---|---|
| axios instance | `data` / `params` |
| Unified request | interceptor injects global fields |
| OpenAPI client | generated method signatures |
| React Query / SWR | hook's second argument |
| Vue composable | composable arguments |

Type residue: `yup`/`zod`/rules, `Form.Item name=`, embedded Swagger.

→ `param_candidates.json`: `{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 — Binding layer

```
Form field → onFinish/handleSubmit → transform → API payload
```

| Binding source | Technique |
|---|---|
| Form submit | follow submit → transform → API |
| Table search | `getFieldsValue()` → `params` |
| Route | `:id` / `?tab=` |
| Interceptor | global `tenantId`, pagination, sign |
| Enum select | `options` → API enum values |

DevTools call stack: trace upward from `fetch`/`XHR.send` to the packet-building function.

#### 1b.3 — The three packet-building questions (≠ Phase 2's three auth gates)

| Question | What to answer |
|---|---|
| **Assembly** | Where the payload is built, traces of transform |
| **Validation** | required, pattern, enum |
| **Transport** | path / query / body / multipart / headers |

The interceptor gate (Phase 2) incidentally reveals globally injected fields (Authorization, `X-Tenant-Id`, sign).

#### 1b.4 — Handover to Phase 3

Candidate fields come from static/binding layer; **required/optional/conditional dependencies** require the Phase 3 parameter matrix + diff + Phase 5 error back-inference.

---

## Phase 2 — The three auth gates

grep in `OUTDIR/js/` (with `head`), write to `config.json` (recipes in the reference):

| Gate | Question | Keywords |
|---|---|---|
| **Render gate** | How is "logged in" determined? | `isLogin`, `getToken`, Cookie/localStorage |
| **Interceptor gate** | What triggers a redirect to `/login`? | `response_code`, `errno`, axios interceptor |
| **Content gate** | Where do menus/permissions come from? | `menu`, `permission`, `role`, `acl`, `routes` |

Do not treat localStorage key names as credentials — they must be confirmed from the chunk/request chain.

**Exit = Gate B**: conclusions go into `config.json`, and `OUTDIR/runtime_harvest.js` / `preload.js` are modified.

### Phase 2b — API observation (optional)

Use `preload.js` inside OUTDIR to confirm session key names, Authorization, nested API URLs:

| Config | Output |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | header observation |
| `extractUrlsFromResponse: true` | sub-APIs inside responses |
| `observe.storageReads/cookieReads: true` | feed back into config |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

Export after each coverage round: `__API_RECON_LOG__`, `__API_RECON_DETAIL__`, `__API_RECON_ROUTES__`, `__API_RECON_OBSERVE__`.

---

## Phase 3 — Runtime

Gate B must already be passed; follow [Boundaries and prohibitions](#boundaries-and-prohibitions-agent-must-read--violating-them-is-going-out-of-scope) · credential-free mock strategy.

Set `"runtimeMode": "depth" | "coverage" | "both"` in `config.json` (template in the reference).

### Hooks and stubs (shared by depth + coverage)

| Tier | Scope | Purpose |
|---|---|---|
| L1 exact | auth/permission/bootstrap stubs | get past first-screen auth |
| L2 negative correction | all JSON responses | not-logged-in codes → success |
| L3 fallback | `/api` etc. not matched by L1 | empty success body, to prop the UI open |

- **depth**: fake auth + `forward` to rewrite business codes + `stubs`; traverse `routes` (hash/history); produce `runtime_api.json`
- **coverage**: inject `preload.js` at **document-start** (CDP `addScriptToEvaluateOnNewDocument` or a Userscript)

Verify: `window.__API_RECON_PRELOAD__` exists; business paths no longer return to `/login`.

```bash
cd recon && npm install
node runtime_harvest.js config.json
```

### 3b — coverage dynamic enumeration (mandatory)

1. Main nav/sidebar — click each item, wait 1–3s for the network
2. Tabs — `role=tab`, `.ant-tabs-tab`
3. Tables — view/edit/details on the first row
4. Toolbar — export, filter, create (**avoid irreversible deletes**)
5. On entering each module — merge APIs/routes
6. SPA — controlled `pushState` for paths not covered by `routes.txt` (forbidden on MPA)

**Parameter trigger matrix** (mandatory): record once per operation type per module, **diff multiple samples**:

| Operation | Parameters usually added |
|---|---|
| List first screen | pagination + default filters |
| Click search | keyword, filter |
| Advanced filter | more optional fields |
| Create/edit | full entity |
| Bulk/export/sort | `ids[]`, `exportType`, `sortField` |

**Under stubs the outbound body/headers are still real** — go by the request. Record → `scan_raw.json`, `param_samples.json`, `api_detail.json`.

- **Vue**: `neutralizeVueRouter: true` + document-start preload
- **React**: `routes.txt` + sidebar clicks + `pushState`
- **both**: 3a depth first, then 3b coverage

---

## Phase 4 — Permission tree restoration

**Trigger**: module pages blank / each route only fetches bootstrap (e.g. locale) → content gate not passed.

| Symptom | Meaning |
|---|---|
| Shell entered successfully | render gate + interceptor gate passed |
| Sidebar items missing / clicking gives blank | stub shape or permission codes incomplete |
| Same and very few APIs per route | `v-if permission` not passing |
| `routes.txt` far fewer than the bundle | must be completed from the auth module |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

Typical chain: `role_permissions` (flat codes) + `permissions/all` (tree) → `getResultTree` → `userRouteAuth[CODE].url`.

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

Intermediate outputs: `route_map.json`, `userRouteAuth.json`, `permissions_tree.json`, `*_stub.json`, `perm_codes_all.txt`.

Stub checks: outer `response_code` matches the interceptor gate; flat codes align with the tree; `routes` covers every link in `route_map`.

After updating `config.json`, **re-run Phase 3**. For large SPAs you can tune `waitUntil`, `routeTimeout`, `perRouteMs` (see reference sections A3/I).

---

## Phase 5 — Merge and report

### Output table

| File | Phase | Content |
|---|---|---|
| `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt` | 1 | static bundles and paths |
| `param_candidates.json` | 1b | static parameter field candidates |
| `config.json` | 2 | the three gates + runtime config |
| `runtime_api.json` | 3a | detailed depth recording (incl. WS/SSE) |
| `param_samples.json`, `scan_raw.json`, `api_detail.json` | 3b | multiple samples, click log, detail |
| `route_map.json` etc. | 4 | permission tree intermediate files (if performed) |
| `params_merged.json` | 5 | merged parameter fields + confidence |
| `api_merged.txt` | 5 | `METHOD /path [params] [static\|runtime\|both]` |
| `site_map.json` | 5 | routes, APIs, params, feature points, limitations |
| **insert_assets** | 5 | write all service and endpoint assets into the asset database |

### 5b — Parameter merging

Diff from `param_samples.json`, **there is no general-purpose merge script**. Confidence rules in reference J7 (high/medium/low/pending-trigger).

### 5c — Error back-inference

Within the authorized scope you may send incomplete requests and read the 400 (**this is parameter recon, not vulnerability testing**): `field 'x' is required`, enum errors, etc. Mind the `data` wrapper, `variables`, and `bizData` before encryption.

The report must state: runtimeMode, number of static/runtime APIs, parameter confidence, uncovered modules, and a summary of `CHANGES.md` relative to the reference scripts.

Suggested `site_map.json` structure:

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

More fields and grep recipes in [reference.md](reference.md).

---

## General notes

- **Framework agnostic**: webpack/Vite/Angular lazy load works the same way
- **Transports**: REST/JSON, GraphQL, WebSocket, SSE; gRPC-web is out of scope
- **SSR**: client-side fetch can be recorded; RSC/Server Actions are not fully enumerable
- **Blind spots**: JSVMP, WASM, strict HMAC/mTLS → static + annotate the limitation
- **Parameter blind spots**: conditional linkage, hidden params, WASM packet building → "pending trigger" / "unreachable"
- **Static is the safety net**: when runtime is blocked, static can still enumerate endpoints

---

## Additional resources

- Grep recipes, `config.json` templates, troubleshooting, hooks, parameter reverse engineering section J, site_map template: **[reference.md](reference.md)**
- Reference script paths are in the [Scripts and gates](#scripts-and-gates) table
