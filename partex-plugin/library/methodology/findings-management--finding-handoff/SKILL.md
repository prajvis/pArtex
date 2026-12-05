---
name: finding-handoff
description: "Generate vuln handoff for pentester. Runs false-positive-check first, produces structured finding summary, delegates Caido Replay collection to caido-replay. Files at ${user_config.workspace}/findings/pending-validation/. Keywords: evidence package."
tags: [worker]
---

# Finding Handoff

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Generate concise, actionable finding file pentester can use to quickly validate vuln. NOT a platform report — internal handoff for rapid human review and reproduction. Output is structured markdown file plus organized Caido Replay collection (for web vulns).

## Reconnaissance & Detection

Before generating handoff, confirm finding meets entry criteria.

- **Bug-triage agent returned TRUE_POSITIVE** — dedicated `bug-triage` agent independently verified finding. Specialists no longer self-triage; verification gate handled by separate agent with no confirmation bias
- **HTTP evidence captured** — for web vulns, relevant requests/responses exist in Caido HTTP History
- **Exploitation evidence exists** — extracted data, unauthorized actions performed, or code execution output available
- **Scope confirmed** — target asset in scope for engagement
- **Not duplicate** — fingerprint absent from `${user_config.workspace}/state/finding-discord/notified.jsonl` (cross-hunt registry). Lower-severity prior row → UPGRADE path, not duplicate

### Pre-Handoff Deduplication Check

Compute fingerprint via `scripts/lib/finding_fingerprint.py`:

```bash
FP=$(python3 ${CLAUDE_PLUGIN_ROOT}/scripts/lib/finding_fingerprint.py \
  "$PROGRAM" "$HOST" "$ENDPOINT" "$VULN_CLASS")
DISP=$(python3 ${CLAUDE_PLUGIN_ROOT}/scripts/lib/finding_registry.py \
  lookup-for-upgrade "$FP" "$SEVERITY")
```

Disposition values:
- `alert` — no prior row; proceed to Step 1
- `skip` — already alerted at equal/higher severity; STOP, do not generate handoff
- `upgrade:<prior-severity>` — prior row at lower severity; proceed, Step 7 emits UPGRADE alert

Consolidation rule: same fingerprint = same bug. Distinct root causes on same endpoint+class collapse — merge evidence into the existing finding file instead of creating new.

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|------------------------|-----------|-----------|
| Finding has passed bug-triage EXPLOIT phase with evidence | Run false-positive-check verification before handoff | [finding-handoff-overview.md](references/finding-handoff-overview.md) |
| False-positive-check returns TRUE POSITIVE | Classify severity AND vuln_class slug (VRT), compute fingerprint, run Step 7 gate, generate finding file | [finding-handoff-overview.md](references/finding-handoff-overview.md) |
| False-positive-check returns FALSE POSITIVE | Stop immediately — do not generate handoff file | [finding-handoff-overview.md](references/finding-handoff-overview.md) |
| Web vulnerability with HTTP requests captured in Caido | Create Caido Replay Collection with ordered sessions | [finding-handoff-overview.md](references/finding-handoff-overview.md) |
| Non-web vulnerability (binary, infrastructure, local) | Skip Caido collection — include all evidence inline in finding file | [finding-handoff-overview.md](references/finding-handoff-overview.md) |
| Single-request PoC fully described in reproduction steps | Skip Caido collection — reproduction steps are sufficient | [finding-handoff-overview.md](references/finding-handoff-overview.md) |
| Multi-step exploit chain requiring ordered requests | Create one Caido session per step, numbered sequentially | [finding-handoff-overview.md](references/finding-handoff-overview.md) |
| Severity unclear or borderline between P-levels | Default to the lower severity — no inflation | [finding-handoff-overview.md](references/finding-handoff-overview.md) |

## Methodology

> **Ordering invariant**: Steps 1-3 (FP-check → classify → gate) run BEFORE any file is written. Reason: hook `finding-discord-enforcer.py` fires on PostToolUse Write — if file written first, hook races skill to POST Discord. Gate-first ordering means hook reads a file that already contains a `**Fingerprint:**` field and a pre-claimed registry row, so hook sees the claim and exits silently.

> **Env contract**: Skill assumes `OPENHUNT_ENV=prod` (default — `${OPENHUNT_ENV:-prod}` literal in gate code). Dev/test invocations MUST `export OPENHUNT_ENV=local` to bypass G3 bounty hard-abort. `HUNT_ID` MUST be exported by setupHunt or dispatcher — it is written to `notified.jsonl` for per-hunt audit. Empty `HUNT_ID` is non-fatal but degrades analytics.

1. **Run false-positive-check gate.** Invoke `false-positive-check` skill on finding. Restate vuln claim precisely: bug, root cause, trigger, impact. Follow standard or deep verification path. Verdict FALSE POSITIVE → stop, report reason. Only TRUE POSITIVE proceed. Cross-ref: `${CLAUDE_PLUGIN_ROOT}/skills/false-positive-check/SKILL.md`.

2. **Classify severity + vuln_class + compute fingerprint.** Assign priority via `vulnerability-rating` skill Severity Decision Algorithm (P1–P5). No inflation. Below P4 → not worth handoff. Assign canonical Bugcrowd VRT slug from `scripts/lib/vrt-slugs.json` (overview: `${CLAUDE_PLUGIN_ROOT}/skills/vulnerability-rating/references/vrt-slugs.md`). Compute fingerprint:

   ```bash
   FINGERPRINT=$(python3 ${CLAUDE_PLUGIN_ROOT}/scripts/lib/finding_fingerprint.py \
       "$PROGRAM" "$HOST" "$ENDPOINT" "$VULN_CLASS")
   ```

   Validate failure → ABORT. Read `${user_config.workspace}/config/program-policy.json` `excludedVulnerabilityTypes` for Step 3 G4. Cross-ref: `${CLAUDE_PLUGIN_ROOT}/skills/vulnerability-rating/SKILL.md`.

3. **Pre-Alert Validation Gate (MANDATORY — runs before file write).** Fail-closed. Single python invocation reads `program-policy.json` + `program-bounty.json` + `scope.json` and emits JSON disposition. Bounty/cap derived inline via `scope_match` (fnmatch + CIDR) — caller does NOT pre-resolve these.

   ```bash
   GATE_JSON=$(python3 -c "$(cat <<'PY'
   import json, os, sys
   sys.path.insert(0, "${CLAUDE_PLUGIN_ROOT}/scripts/lib")
   from finding_fingerprint import validate_slug
   import finding_registry as fr
   from scope_match import resolve_bounty_group, resolve_cap

   fp, sev, program, vuln_class, host, endpoint, env = sys.argv[1:8]
   policy_path = sys.argv[8]
   bounty_path = sys.argv[9]
   scope_path = sys.argv[10]

   def _load(path):
       try:
           with open(path) as f: return json.load(f)
       except (OSError, json.JSONDecodeError): return None

   policy = _load(policy_path) or {}
   bounty_doc = _load(bounty_path)
   scope = _load(scope_path) or {}
   excluded = policy.get("excludedVulnerabilityTypes", []) or []
   asset_cap = resolve_cap(host, scope)
   group = resolve_bounty_group(host, scope)

   def out(verdict, **kw):
       print(json.dumps({"verdict": verdict, "fingerprint": fp, **kw}))
       sys.exit(0)

   if sev not in ("P1","P2","P3","P4"):
       out("ABORT", gate="G1", reason=f"severity={sev!r} not in P1-P4")
   if not program or program.lower() == "unknown":
       out("ABORT", gate="G2", reason="program empty or Unknown")
   try:
       validate_slug(vuln_class)
   except ValueError as e:
       out("ABORT", gate="G2b", reason=str(e))
   if group is None and env != "local":
       out("ABORT", gate="G3", reason=f"host {host!r} not in scope.json assets")
   effective_sev = sev
   if asset_cap in ("P1","P2","P3","P4"):
       rank = {"P1":1,"P2":2,"P3":3,"P4":4}
       if rank[asset_cap] > rank[sev]:
           effective_sev = asset_cap
   bounty_range = ""
   if bounty_doc and group is not None:
       bt = bounty_doc.get("bountyTable", []) or []
       if 0 <= group < len(bt):
           keys = {"P1":("criticalMin","critical"),"P2":("highMin","high"),
                   "P3":("mediumMin","medium"),"P4":("lowMin","low")}[effective_sev]
           lo, hi = bt[group].get(keys[0]), bt[group].get(keys[1])
           if lo is not None and hi is not None:
               bounty_range = f"${lo} – ${hi}"
   if not bounty_range and env != "local":
       out("ABORT", gate="G3", reason="bounty unresolved in non-local env")
   if not bounty_range:
       bounty_range = "N/A (local)"
   if vuln_class in excluded:
       out("SKIP", gate="G4", effective_severity=effective_sev, bounty_range=bounty_range,
           reason="vuln_class in excludedVulnerabilityTypes")
   disp = fr.lookup_for_upgrade(fp, effective_sev)
   if disp == "skip":
       out("SKIP", gate="G6_G7", effective_severity=effective_sev, bounty_range=bounty_range,
           reason="duplicate fingerprint")
   if disp.startswith("upgrade:"):
       prior = disp.split(":",1)[1]
       out("UPGRADE", effective_severity=effective_sev, bounty_range=bounty_range, prior_severity=prior)
   out("ALERT", effective_severity=effective_sev, bounty_range=bounty_range)
   PY
   )" "$FINGERPRINT" "$SEVERITY" "$PROGRAM" "$VULN_CLASS" "$HOST" "$ENDPOINT" "${OPENHUNT_ENV:-prod}" \
      "${user_config.workspace}/config/program-policy.json" \
      "${user_config.workspace}/config/program-bounty.json" \
      "${user_config.workspace}/config/scope.json")

   VERDICT=$(echo "$GATE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["verdict"])')
   EFFECTIVE_SEVERITY=$(echo "$GATE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("effective_severity",""))')
   BOUNTY=$(echo "$GATE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("bounty_range",""))')
   PRIOR_SEVERITY=$(echo "$GATE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("prior_severity",""))')
   SKIP_REASON=$(echo "$GATE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("reason",""))')
   ```

   Behavior by verdict:

   | Verdict | Action |
   |---|---|
   | `ABORT` | Stop. Do NOT write finding file. Report gate+reason to caller. |
   | `SKIP` | Continue to Step 4 (file write). Append SKIP row to `notified.jsonl` via `register` (no claim). No Discord POST in Step 9. |
   | `UPGRADE` | Run Step 3.5 claim. On claim success: continue to Step 4 + Step 9 emits UPGRADE alert. On claim failure: another worker owns this fingerprint — treat as SKIP. |
   | `ALERT` | Run Step 3.5 claim. Same claim-success-vs-failure logic. |

   `EXCLUDED_JSON` = `program-policy.json.excludedVulnerabilityTypes` (JSON-serialized). `ASSET_MAX_SEVERITY` = scope.json asset's `maxSeverity` (`""` if uncapped). `OPENHUNT_ENV=local` bypasses G3 only.

3.5. **Atomic fingerprint claim (ALERT/UPGRADE only).** Prevents hook ↔ skill race:

   ```bash
   if [ "$VERDICT" = "ALERT" ] || [ "$VERDICT" = "UPGRADE" ]; then
     CLAIM=$(python3 ${CLAUDE_PLUGIN_ROOT}/scripts/lib/finding_registry.py \
       claim "$FINGERPRINT" "$FINDING_FILE")
     if [ "$CLAIM" != "claimed" ]; then
       VERDICT="SKIP"  # another worker (hook or parallel skill run) owns this fingerprint
       echo "[finding-handoff] fingerprint $FINGERPRINT already claimed — downgrading to SKIP"
     fi
   fi
   ```

   `claim` returns `claimed` on first writer, `skip` on subsequent. TTL=120s; stale pending rows reclaimable.

4. **Ensure output dir exists.** Create findings output dir if missing. Primary path: `${user_config.workspace}/findings/pending-validation/`. If `${user_config.workspace}/` doesn't exist (local testing, validation environments), use `./findings/pending-validation/` in cwd. Run `mkdir -p <chosen-path>`.

5. **Generate or update the finding file (dedup by fingerprint — NEVER duplicate).** One vuln = one file across the whole engagement. Before writing, locate any existing file for this `$FINGERPRINT`:

   ```bash
   EXISTING=$(python3 ${CLAUDE_PLUGIN_ROOT}/scripts/lib/finding_registry.py lookup "$FINGERPRINT" \
     | python3 -c 'import json,sys; r=json.load(sys.stdin); print((r or {}).get("file_path",""))')
   if [ -z "$EXISTING" ]; then
     EXISTING=$(grep -rliE "Fingerprint:?\*\*:? *$FINGERPRINT" \
       ${user_config.workspace}/findings/pending-validation/ \
       ${user_config.workspace}/findings/confirmed/ 2>/dev/null | head -1)
   fi
   ```

   - **EXISTING found** → UPDATE that file in place: Read it, merge the NEW evidence (added reproduction steps, Caido request/response IDs, impact detail) into the existing sections — do NOT append a second copy of unchanged content, do NOT create a second file. Keep its directory (never pull a file out of `confirmed/`). If the new `EFFECTIVE_SEVERITY` is HIGHER than the file's current severity: update the `**Severity**` field AND `mv` the `P<sev>-` filename prefix to match, then `finding_registry.py register-upgrade`.
   - **No EXISTING** → write a new file `${user_config.workspace}/findings/pending-validation/P<severity>-FINDING-<YYYYMMDD>-<slug>.md` (e.g., `P1-FINDING-20260329-idor-user-profile.md`) using the template below. `EFFECTIVE_SEVERITY` (post-cap) sets the filename prefix + Severity field.

   **Real evidence only — ZERO placeholders.** Replace EVERY `[...]` token in the template with the real captured value: exact URLs, params, headers, payloads, real Caido request/response IDs, real response excerpts. NEVER ship a finding containing template brackets, `TODO`/`FIXME`, invented hosts/IDs, or fabricated output. The `evidence-integrity-guard` PreToolUse hook rejects any finding write still holding placeholders. Evidence = the minimum real bytes that prove exploitation.

   ```markdown
   # FINDING: [Bug Class] in [Location] allows [Attacker] to [Impact against Victim]

   **Program:** [program slug]
   **Host:** [hostname only — no scheme/path/port]
   **Endpoint:** [/path with raw IDs as captured]
   **Vuln Class:** [bugcrowd-vrt-slug — e.g. broken-access-control.idor.read]
   **Fingerprint:** [16-hex from finding_fingerprint.py]
   **Severity:** P[1-4] — [Critical/High/Medium/Low]
   **Target:** [host/application]
   **Date:** [YYYY-MM-DD]
   **Caido Collection:** [collection name, or "N/A"]

   ## Preconditions

   - **Attacker:** [auth level, account type, network position — or "Unauthenticated, public internet"]
   - **Victim:** [who is affected, what they must do — or "Any authenticated user, no interaction required"]
   - **Environment:** [specific config, feature flags — or "Default configuration"]

   ## Description

   [2-3 sentences using attacker-victim framing. "The attacker can [action] because [root cause], gaining [specific impact] against the victim." No passive voice.]

   ## Impact

   [What the attacker gains from the victim. Name the attacker, name the victim, state the gain. Specific: data extracted, actions performed, accounts compromised, blast radius, scalability. State only what the PoC demonstrated — no hedging, no "could potentially."]

   ## Reproduction Steps

   1. [Attacker action with exact URL, parameter, header, or payload]
   2. [Next attacker action]
   3. [Continue until exploitation is fully demonstrated and attacker's gain is visible]

   ## Proof of Concept

   [PoC that demonstrates exploitation impact — not just bug existence. XSS: `document.domain` or cookie exfil. IDOR: victim's sensitive data returned. SSRF: internal resource read. Include the PoC inline (curl, Python, HTML) or reference the Caido collection.]

   ## Evidence

   [Key request/response excerpts proving exploitation. Show the attacker's gain: the victim's data in the response, the unauthorized action confirmed, the extracted secret. Minimal — only what proves impact.]

   ## Recommended Validation

   - [ ] [What the tester should check first]
   - [ ] [Additional validation steps]
   - [ ] [Edge cases to confirm]
   ```

6. **Create Caido Replay Collection (web vulns only).** Follow `caido-replay` skill methodology to create evidence-quality Replay Collection. Cross-ref: `${CLAUDE_PLUGIN_ROOT}/skills/caido-replay/SKILL.md`.

   Collection MUST:
   - Be named per convention: `[PV] [<severity>] <Bug Class> — <host> <endpoint>` (e.g., `[PV] [P2] IDOR — api.target.com /api/users/:id`)
   - Have sessions numbered `01`, `02`, etc. with descriptive names
   - Have every session containing completed request+response pair (no empty sessions)
   - Tell exploitation story when walked top-to-bottom by tester

   Use workflow from caido-replay skill: `replay` to atomically create sessions with durable entries, `move-session` to place in collection, `rename-session` with zero-padded step numbers. Do NOT use `create-session` + `execute-session` (ghost entry bug — entries not persisted). See caido-replay skill for complete methodology, collection patterns, worked examples.

   **Mass Assignment Findings — Additional Checklist**

   Before generating submission report for any mass assignment finding:

   - [ ] Confirmed field is NOT sent by app UI (checked HTTP History for browser-initiated requests)
   - [ ] Confirmed field is NOT referenced in any JS bundle form/payload construction
   - [ ] Confirmed field is NOT accessible via any UI page calling same endpoint (checked multiple pages, not one tested)
   - [ ] Cited HTTPQL query used and result (no browser-initiated requests found containing field)

   If any checkbox can't be checked, finding must go back to specialist for UI verification before report generated.

7. **Verify handoff.** Read finding file back, confirm all sections present. Caido collection created → list collections to confirm exists with named sessions. Confirm reproduction steps would work from scratch in clean session.

8. **Send Discord notification.** Conditional on Step 3 verdict ∈ {`ALERT`, `UPGRADE`} AND Step 3.5 claim succeeded. SKIP verdict: still append a SKIP row to registry but no POST. Build payload with `python3 json.dumps` then defang every URL field via `scripts/lib/defang.py` BEFORE POST. Defang rules: `http`→`hxxp`, `https`→`hxxps`, dots in URL → `[.]`. Defang idempotent. NEVER defang the webhook endpoint URL itself.

   For `VERDICT=SKIP`, register audit row (no POST):

   ```bash
   python3 ${CLAUDE_PLUGIN_ROOT}/scripts/lib/finding_registry.py register "$(python3 -c '
   import json, os
   print(json.dumps({
     "fingerprint": os.environ["FINGERPRINT"],
     "file_path": os.environ["FINDING_FILE"],
     "alert_skipped_reason": os.environ.get("SKIP_REASON","unspecified"),
     "discord_message_id": "",
     "vuln_class": os.environ.get("VULN_CLASS",""),
     "program": os.environ.get("PROGRAM",""),
     "host": os.environ.get("HOST",""),
     "endpoint": os.environ.get("ENDPOINT",""),
     "severity": os.environ.get("EFFECTIVE_SEVERITY",""),
   }))
   ')"
   # then skip rest of Step 8
   ```

   For `VERDICT ∈ {ALERT, UPGRADE}`:

   `EFFECTIVE_SEVERITY` = capped severity from Step 7 gate JSON (matches `maxSeverity` cap when present). Discord embed shows capped only — no `(capped P3)` annotation, no original `Severity` reveal.

   `TITLE_PREFIX` derived from gate verdict:
   - `ALERT` → `🚨 P<n>` (or color-matched emoji per severity)
   - `UPGRADE` → `🔺 UPGRADED: P<prior> → P<new>` prefix replaces standard emoji

   ```bash
   WEBHOOK="${DISCORD_WEBHOOK_FINDINGS:-$DISCORD_WEBHOOK_URL}"

   PAYLOAD=$(python3 -c "$(cat <<'PY'
   import json, sys
   sys.path.insert(0, "${CLAUDE_PLUGIN_ROOT}/scripts/lib")
   from defang import defang_discord_payload
   sev, title, summary, color, program, bounty, target, finding, fp, verdict, prior = sys.argv[1:12]
   if verdict == "UPGRADE":
       full_title = f"🔺 UPGRADED: {prior} → {sev} — {title}"
   else:
       full_title = f"🚨 {sev} — {title}"
   payload = {"embeds":[{
       "title": full_title,
       "description": summary,
       "color": int(color),
       "fields": [
           {"name":"Program","value":program,"inline":True},
           {"name":"Severity","value":sev,"inline":True},
           {"name":"Bounty Range","value":bounty,"inline":True},
           {"name":"Target","value":f"`{target}`","inline":False},
           {"name":"Finding File","value":f"`{finding}`","inline":False},
           {"name":"Fingerprint","value":f"`{fp}`","inline":False},
       ],
   }]}
   print(json.dumps(defang_discord_payload(payload)))
   PY
   )" "$EFFECTIVE_SEVERITY" "$TITLE" "$SUMMARY" "$COLOR" "$PROGRAM" "$BOUNTY" "$TARGET" "$FINDING_FILE" "$FINGERPRINT" "$VERDICT" "$PRIOR_SEVERITY")

   DISCORD_WEBHOOK_URL="$WEBHOOK"  # discord.com/api/webhooks host exempt from ccurl chokepoint
   RESPONSE=$(curl -s -X POST "$DISCORD_WEBHOOK_URL?wait=true" \
     -H "Content-Type: application/json" \
     --data-raw "$PAYLOAD")
   MSG_ID=$(echo "$RESPONSE" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id",""))' 2>/dev/null || echo "")
   ```

   `?wait=true` query param makes Discord return the created message body so `MSG_ID` can be captured for `notified.jsonl`.

   Color codes by severity: P1 Critical = `16711680` (red), P2 High = `16744448` (orange), P3 Medium = `16776960` (yellow), P4 Low = `5025616` (grey-blue). Color follows `EFFECTIVE_SEVERITY`.

   **Bounty Range**: Look up eligible bounty from `${user_config.workspace}/config/program-bounty.json`. `bountyTable` array contains per-asset-group ranges. Match target asset to correct row via asset's `bountyGroup` from `${user_config.workspace}/config/scope.json`, then severity key: P1 → `criticalMin`–`critical`, P2 → `highMin`–`high`, P3 → `mediumMin`–`medium`, P4 → `lowMin`–`low`. Use `EFFECTIVE_SEVERITY` (post-cap) for lookup. `program-bounty.json` missing + `OPENHUNT_ENV=local` → `"N/A (local)"`. `program-bounty.json` missing in prod → G3 ABORT at Step 7 — never reach this step.

   Webhook call fails → retry once. Still failing → log to `failed.jsonl`, do NOT mark notified. File output always mandatory.

   On 2xx response, append registry row:

   ```bash
   python3 ${CLAUDE_PLUGIN_ROOT}/scripts/lib/finding_registry.py register "$(python3 -c '
   import json, sys, os
   row = {
     "fingerprint": os.environ["FINGERPRINT"],
     "file_path": os.environ["FINDING_FILE"],
     "discord_message_id": os.environ.get("MSG_ID",""),
     "severity": os.environ["EFFECTIVE_SEVERITY"],
     "vuln_class": os.environ["VULN_CLASS"],
     "program": os.environ["PROGRAM"],
     "host": os.environ["HOST"],
     "endpoint": os.environ["ENDPOINT"],
     "hunt_id": os.environ.get("HUNT_ID",""),
   }
   print(json.dumps(row))
   ')"
   ```

   For `VERDICT=UPGRADE`, also append to `upgraded.jsonl`:

   ```bash
   python3 ${CLAUDE_PLUGIN_ROOT}/scripts/lib/finding_registry.py register-upgrade "$(python3 -c '
   import json, os
   print(json.dumps({
     "fingerprint": os.environ["FINGERPRINT"],
     "prior_severity": os.environ["PRIOR_SEVERITY"],
     "new_severity": os.environ["EFFECTIVE_SEVERITY"],
     "file_path": os.environ["FINDING_FILE"],
   }))
   ')"
   ```

9. **Report handoff summary.** Output:
   - **Verdict:** TRUE POSITIVE
   - **Severity:** P[1-4] (effective, post-cap)
   - **Fingerprint:** [16-hex]
   - **Alert Disposition:** ALERT | UPGRADE | SKIP | ABORT
   - **Finding file:** `${user_config.workspace}/findings/pending-validation/P<severity>-FINDING-<YYYYMMDD>-<slug>.md`
   - **Caido Collection:** [name] (or N/A)
   - **Discord Message ID:** [from notified.jsonl] (or `n/a — skipped/aborted`)

## Technique Reference Index

### Core Guides
| Reference | Covers |
|-----------|--------|
| [finding-handoff-overview.md](references/finding-handoff-overview.md) | Handoff format, conventions, and tester workflow |

### Cross-Referenced Skills
| Skill | Role in Handoff |
|-------|----------------|
| false-positive-check (`${CLAUDE_PLUGIN_ROOT}/skills/false-positive-check/SKILL.md`) | Mandatory verification gate before handoff |
| bug-triage-methodology (`${CLAUDE_PLUGIN_ROOT}/skills/bug-triage-methodology/SKILL.md`) | Loaded by the dedicated `bug-triage` agent — independent verification gate that must return TRUE_POSITIVE before this skill runs |
| bug-report-writing (`${CLAUDE_PLUGIN_ROOT}/skills/bug-report-writing/SKILL.md`) | Downstream platform submission (after human validation) |
| caido-replay (`${CLAUDE_PLUGIN_ROOT}/skills/caido-replay/SKILL.md`) | Replay collection creation for web vulnerability evidence |
| caido-mode (`${CLAUDE_PLUGIN_ROOT}/skills/caido-mode/SKILL.md`) | CLI for Caido operations (search, replay, sessions, collections) |
