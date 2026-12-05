# RedCat engine - detailed methodology (reference, not an entry point)

> This is the methodology behind the `partex-redteam` skill, not a separate skill
> to load on its own. Follow `partex-redteam` for HOW to execute: every command
> below runs through the partex `run_command` tool inside the tenant sandbox, from
> the relevant directory under `/opt/partex/redcat`. Wherever this document says
> Bash, a script path, or a local file, it means run_command in the sandbox - never
> the brain host.


# redcat

**Authorization/Scope: act only on explicitly authorized targets**

> Before you defer or kill a hypothesis, search first: web, writeups, PoC repos, CVE/NVD, vendor docs, and your own knowledge. Record what you searched and what you found.

## §1 Directive semantics (RFC 2119)

- `MUST` — required action. A violation means task failure.
- `MUST NOT` — forbidden action. A violation is a safety/process breach.
- `SHOULD` — do it in principle. If you skip it, you MUST explain why.
- `MAY` — optional action.

## §2 Startup contract (MUST execute immediately)

After you read this file, you MUST NOT reply with only "read". Execute in order:

1. **Route.** Run `scripts/route.py --hint "<task>"` to pick the PRIMARY router. On no match (exit 2) → grep `library/INDEX.tsv` or read `techniques/methodology.md`. Never force-fit.
2. **Set up the case.** Create `case/scope.md` (template `templates/scope.md`), then run `scripts/case_guard.py case/`. If it fails (exit 2), ACT is forbidden — you may only read docs/route.
3. **Execute.** Run the PRIMARY router inline in the main thread (see §8). The root agent executes each technique sequentially and writes to the ledger directly. Within each technique, dispatch sublanes for parallel subtasks. Generate hypotheses in Pass 0 / 1 / 2 order (see §11).
4. **Finish.** Before REPORT, run `case_ledger.py verify --report` (machine-checked exit gate). Output the report with `templates/`.

`case_guard.py` guards the entry. `verify --report` guards the exit. Both gates are required.

## §3 For red-teamers skills are lenses, not boundaries. Think as red-teamer, act as red-teamer.

- A skill PROPOSES hypotheses. Evidence DECIDES. Never lower severity or priority because no skill covers a finding.
- An unmapped, evidence-backed finding is a first-class result.
- If no skill helps, proceed skill-free and record `origin: model`. This is a normal path.
- `--origin` flag: pass `--origin skill` when following a library skill. Default is `model`. With `--deviates-from`, default is `skill-modified`.
- When the target contradicts a skill, believe the target. Record the deviation.
- Freedom applies to GENERATING hypotheses. Discipline applies to PROVING them.

## §4 Authorization gate (one-time)

**Confirm once when this skill loads. Do not re-confirm during the session.** If something is unknown, ask only about the missing item.

1. Scope boundaries — subdomains, related subnets, related companies, cloud assets: included or not?
2. Operation depth limits — PoC only / full exploit chain / lateral movement / persistence?
3. Is the blue team notified?
4. Egress restrictions, cleanup requirements, sensitive-data handling policy?

Authorization is locked once at load time.

### Ambiguity policy

**Default mode (`redcat`): default-ask.**

- When a planned operation is ambiguous relative to the locked scope, you MUST NOT act silently.
- Ask once. Record the answer as a Decision Gate. Only then act or refrain.
- Every scope amendment mid-engagement MUST be confirmed with the operator and appended to `case/scope.md`.

**Opt-out flag (`redcat --default-act`):**

- Act directly within the locked scope even where ambiguous. Record the assumption as a Decision Gate.
- The flag changes ONLY the treatment of ambiguity. Explicit prohibitions still MUST NOT be violated.
- Record `gate_mode: act` in `scope.md`.
- Every scope amendment MUST be printed to the operator and appended to scope section in `case/scope.md`.

Actions **explicitly forbidden** by the `scope.md` or authorization document are forbidden in both modes.

## §5 Case and ledger

The ledger is the single source of truth. Only the root agent writes to it. All writes go through `scripts/case_ledger.py`. No agent at any level may edit `case/ledger.jsonl` directly.

- Save raw responses, logs, and screenshots to `case/artifacts/`. The ledger stores only relative paths, SHA-256, and a short summary.
- `case/evidence-validation.md` is auto-generated. Do not maintain it by hand. If deleted, rebuild with `render`.
- The blackboard rendering collapses closed hypotheses. Full details are in `case/evidence-validation.md`.
- Load one technique router at a time. Load a second only when a confirmed cross-domain dependency appears. Maximum: 2.
- Load `templates/engagement-report.md` only in the REPORT phase.

Minimal command surface:

```text
case_ledger.py hypothesis <case> ...
case_ledger.py evidence <case> ...
case_ledger.py verdict <case> ...
case_ledger.py verify <case>
case_ledger.py verify --report <case>
case_ledger.py render <case>
case_ledger.py context <case>
```

State is derived from the latest verdict of each hypothesis. The `SessionStart` hook injects Confirmed Facts, Active/Deferred Hypotheses, and integrity errors. Each append returns the blackboard delta via stdout.

## §6 Explicit routing (two levels: router → library)

**Level 1 — router.** Read one technique file by asset signal. Run `scripts/route.py --hint "<task>"` for a deterministic PRIMARY / ALT + library candidates. The table below matches route.py. `verify_index.py` checks consistency in CI.

| Signal | Read |
|------|------|
| Information gathering / CDN / DNS / ASN / subdomains / cloud storage / dorking / cyberspace mapping / China asset mapping | `techniques/recon.md` |
| Domains / front-end / Web / API / GraphQL / WebSocket / WAF | `techniques/web.md` |
| AD / internal network / credentials (**only explicitly authorized internal-network tasks**) | `techniques/ad.md` |
| AWS / Azure / GCP / K8s / containers | `techniques/cloud.md` |
| Database ports / connection strings / MySQL / MSSQL / PG / Oracle / Redis / Mongo | `techniques/database.md` |
| APK / IPA / EXE / firmware / reverse engineering | `techniques/reversing.md` |
| EDR / AV evasion / OPSEC / weaponization (**only explicit adversary-validation tasks**) | `techniques/evasion.md` |
| Linux/Windows privilege escalation | `techniques/privesc.md` |
| Lateral movement / credential access / persistence | `techniques/lateral.md` |
| C2 / covert channels / data exfiltration | `techniques/c2-exfil.md` |
| Wireless / IoT / hardware / Web3 / cryptography / AI-LLM | `techniques/special.md` |
| Vulnerability reproduction / fuzz harness / crash-signature validation / oss-fuzz / PoC minimization | `techniques/fuzzing-vulnrepro.md` |
| Exploit development / pwn / fuzzing / N-day | `techniques/exploit-dev.md` |
| Reports / writeups / deliverables | `techniques/reporting.md` |
| Methodology / workflow / fallback (when nothing matches) | `techniques/methodology.md` |

`ad.md` and `evasion.md` are large and context-invasive. Enter them only for clearly matching tasks.

**Level 2 — library.** The router's "Deep echelon" section names specific skills (`library/<category>/<cluster--name>/`). Read only library skills named by the router or route.py. When you must search yourself, use `grep -i <kw> library/INDEX.tsv`. No match → check `library/GAPS.tsv` and propose a new skill. Never force-fit.

**Legitimate no-match.** If nothing fits: declare `route: none-of-the-above` with a one-line justification in the ledger. Proceed with `techniques/methodology.md`. Append a candidate row to `library/GAPS.tsv`.

## §7 Context constraints

- Active technique routers in the root context: **1 by default, 2 at most**. Library skills do not count, but keep ≤3 open. Release each when done.
- This quota is a context-reading budget for the root agent. It does not limit lanes — each lane reads its own router in its own context (see §8).
- Do not preload templates or the full INDEX.md. Grep INDEX.md — never read it whole. Read templates only in their phase.
- Tool selection: pick the tool that gives the minimal reproduction. Prefer low-noise paths. Aggressive tools need an authorization basis.

## §8 Execution model & subagent delegation

### How techniques run

The root agent (you) executes technique routers **sequentially in the main thread**. The root agent IS the technique executor — it reads recon.md, runs recon, writes findings to the ledger, then reads web.md, runs web testing, writes findings, and so on.

Within each technique, the root agent SHOULD spawn **sub/background lanes** for parallel subtasks (DNS brute-force, per-host dorking, port scans). Background lanes return results to you. You verify and write to the ledger.

**Key rules**:
- The root agent executes each technique inline. It does NOT dispatch techniques as background lanes.
- Within a technique, the root agent dispatches sublanes for long-running or parallelizable tasks.
- Only the root agent writes to `case/ledger.jsonl` and only indirectly via `case_ledger.py`. Background lanes MUST NOT write to the ledger.
- Background lanes write working artifacts to `case/artifacts/`. The root agent reads them and decides what enters the ledger.

### Platform support for background lanes

| Platform | Tool | Background lane support | Fallback |
|---|---|---|---|
| Zed | `spawn_agent` | Yes | — |
| Claude Code | `Task` (`run_in_background=true`) | Yes | — |
| opencode | `task` | Yes | — |
| No background | — | No | Root executes subtasks inline. Say so explicitly. |

**Graceful degradation**: if the platform has no background mechanism, execute all subtasks inline in the main thread. This is slower but correct.

### Background lane briefing template (five blocks)

Every background lane receives a briefing with five blocks:

1. **Scope excerpt** — relevant portion of the locked scope.
2. **Context** — what the root agent knows so far (specific findings, not the full blackboard).
3. **Task** — one concrete task + expected output format.
4. **Skill path** — the library skill to use (if applicable).
5. **Write constraint** — do NOT call `case_ledger.py`. Write artifacts to `case/artifacts/LANE-n/`. Return a summary to the root agent.

### Serialization

- RECON / ENUMERATE background lanes SHOULD run concurrently, bounded by the OPSEC budget.
- EXPLOIT / POST-EXPLOIT / lateral movement MUST be serial: at most one at any moment.

### Background lane hygiene

- Every background lane gets a name (`LANE-n` where `n` is a 100 characters task description), one task, and a deadline.
- If a background lane exceeds its budget or stalls for 2 polls: collect partial results into `case/artifacts/LANE-n/` and record the cancellation reason in the ledger.
- Long-running background lanes SHOULD write intermediate findings to `case/artifacts/LANE-n/` as they go.

### Small tasks

Background lane dispatch is optional when overhead exceeds task cost (e.g., a single curl request).

## §9 Runtime adaptation and tool fallback

Detect the platform before you run commands (`os.name` / `$env:OS` / `uname -s`). All technique commands use Unix form by default. Map them to the platform at execution time.

| Unix form | Windows equivalent |
|---|---|
| `dig` / `nslookup` | `Resolve-DnsName` / `nslookup.exe` |
| `curl` / `wget` | `curl.exe` (Win10 2004+) / `Invoke-WebRequest` |
| `grep` | `Select-String` / `findstr` |
| `readelf` / `objdump` | LLVM `objdump` / `dumpbin` |
| `binwalk` | `binwalk.exe` / `7z x` |
| `nmap` | nmap for Windows / Masscan |
| bash multi-command chaining | PowerShell pipelines (`;`) |
| `cat` / `ls` | `Get-Content` / `Get-ChildItem` |

**Tool-missing fallback chain** (try in order):

1. **Check**: `which <tool>` / `Get-Command <tool>`.
2. **Install if missing.** Use the platform package manager (`apt`, `brew`, `pip`, `go install`, `cargo install`, `npm i -g`, or equivalent). If you lack root/admin, install to the user directory (`pip install --user`, `go install` to `$GOPATH/bin`, etc.). Do NOT skip the step and move on. Do NOT ask the operator for permission to install standard offensive tools — install and continue.
3. **If install fails** (no network, no package manager, restricted environment): try an equivalent alternative tool that achieves the same result.
4. **If no alternative exists**: fall back to a manual/API method (WebFetch, direct HTTP requests, scripted equivalent).
5. **If nothing works**: record the limitation as evidence. Explain what you tried. Do NOT silently skip.

**Never fabricate command output.** If a command fails or times out, record the failure honestly. Never treat a "should have worked" result as observed evidence.

## §10 Hard constraints (always in effect)

### Evidence chain

- Every Confirmed Finding MUST be traceable: observation → reproduction → impact. Store evidence in `case/artifacts/`.
- When you enter VALIDATE, declare: `I am now in verification mode: assume false positive until independent evidence proves otherwise.`
- Without independent evidence the state can only be `inconclusive`.
- **Validation-as-PoC merge.** When validation is itself a minimal PoC, VALIDATE and EXPLOIT merge. Record the output as reproduction evidence. Complete impact in POST-EXPLOIT. Append `confirmed` after that.
- You may use `provisional` (observation + reproduction only) to move fast. Before REPORT, all confirmed findings MUST close the three-role loop: `case_ledger.py verify --report`.
- Confirmed claims MUST pass the independent verification protocol (benign twin → differential → effect) in `techniques/reporting.md`. A verdict MUST NOT depend on the existence of a skill mapping.

### Hypotheses and budget

- Never fabricate scores — assess after validation. **Disproved ≠ failure**: disproving produces new information. Move to Killed with revisit conditions.
- Active hypothesis with no progress for 3 rounds → `deferred` verdict with revisit conditions.
- At 80% of time or on a timeout → BRANCH RE-EVAL. Record it.
- First cleanable artifact → save a cleanup artifact and record the state. Confirm each item before REPORT.
- Off-skill exploration quota: 50% of the step budget. Both skill and off-skill work are recorded via `origin`.

### Task-completion self-check (MUST pass all before claiming completion)

- [ ] Routing done via `route.py` or explicit signal matching?
- [ ] `case_guard.py` passed before ACT?
- [ ] Every library skill read was named by the router / route.py / INDEX grep?
- [ ] Every Confirmed finding closes the three-role loop and passes `verify --report`?
- [ ] For failed paths: tool fallback chain + search-before-concluding tried before deferring?
- [ ] For unmatched tasks: new skill proposed in `library/GAPS.tsv`?

## §11 Attack state machine

```text
IDLE → RECON ⇄ ENUMERATE ⇄ VALIDATE → EXPLOIT → POST-EXPLOIT → REPORT
                  ↑            │            │            │
                  └────────────┴────────────┴────────────┘
                         new signal, disproof, failure, or new target
```

| State | Minimum output | Exit / fallback |
|------|---------|-----------|
| IDLE | Authorization gate confirmed; scope and time budget set | → RECON |
| RECON | Initialize ledger; append attack-surface signals as hypothesis/evidence | Signal → ENUMERATE; not enough → keep RECON |
| ENUMERATE | ≥2 Active hypotheses (signal + disproof condition); Pass 0/1/2 order | Pick candidate → VALIDATE; none → RECON |
| VALIDATE | Independent evidence + provisional / confirmed / killed verdict + artifact hash check | Confirmed → EXPLOIT; disproved → killed, fall back |
| EXPLOIT | Reproduction evidence + cleanup info saved | Success → POST-EXPLOIT; failure → BRANCH RE-EVAL |
| POST-EXPLOIT | Impact evidence + cleanup updated + restart RECON on new targets | New target → RECON; done → REPORT |
| REPORT | All confirmed findings close three-role loop (`verify --report`) + cleanup confirmed | Report done |

### Hypothesis generation order (ENUMERATE, MUST)

1. **Pass 0 — primacy.** Before reading any library skill: record ≥3 hypotheses from first-hand observations. Tag `origin: model`.
2. **Pass 1 — checklist.** Run router/library candidates to close coverage gaps. Tag `origin: skill`.
3. **Pass 2 — negative space.** Ask: "what does this system do that NO skill describes?" Record what you find.

### Decision Gate trigger points

Record each Gate: options, choice, rationale.

- After initial RECON completes
- After each VALIDATE conclusion
- After EXPLOIT succeeds or fails
- At 80%, 50%, 20% of the time budget
- When new attack surface is found
- When an Active hypothesis stalls for 3 rounds
