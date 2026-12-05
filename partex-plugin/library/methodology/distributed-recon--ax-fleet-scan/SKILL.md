---
name: ax-fleet-scan
description: "Distributed cloud scanning with the Ax (attacksurge) framework — deploy ephemeral instance fleets, list/cost-check them, run parallelized recon/vuln scans (subfinder, httpx, nuclei, ffuf, nmap, puredns) split across the fleet, then tear down. Horizontal vs vertical scaling. Hard cost guardrails: per-scan budget cap + max-instance cap + mandatory teardown. Keywords: axiom, ax fleet, axiom-scan, distributed recon, cloud fleet, spinup."
tags: [worker]
---

# Ax Fleet Scan — Distributed Cloud Scanning

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**


> **GATE — load only with a cloud account.** This skill applies ONLY when an ax cloud account
> is configured (`ax account ls` returns a profile). **With no cloud account, recon runs
> locally** (see recon-unauth **Phase 0** — bare bbot/httpx/ffuf on this
> machine, identical ORDM output) — **do not load this skill** in that case.

Ax (https://ax.attacksurge.com, the maintained `axiom-` fork) deploys **fleets of fresh,
ephemeral cloud instances** baked with security tooling, then splits a scan across them so
a big job finishes in a fraction of the wall-clock time. Lifecycle is four steps:
**deploy → list → scan → teardown.**

Supported providers: DigitalOcean, AWS, Linode, IBM Cloud, Azure, Hetzner, GCP.

Command forms are interchangeable — `ax <x>` (modern wrapper) == `axiom-<x>` (legacy
script). Use whichever your install ships.

---

## ⛔ COST GUARDRAILS — read first, non-negotiable

Cloud instances bill **per hour while running**. A fleet is the easiest way to run up a
surprise bill. These rules are mandatory, not advisory:

1. **No deploy or scan without a preflight cost check.** Run the guard FIRST, every time:
   ```bash
   scripts/ax-budget-guard.sh -n <instances> -r <hourly_usd_per_instance> -t <max_hours>
   # or feed the $/M figure straight from `ax ls`:
   scripts/ax-budget-guard.sh -n <instances> -M <monthly_usd_per_instance> -t <max_hours>
   ```
   Exit 0 = proceed. Non-zero = **ABORT**; do not run `ax fleet` / `ax scan`. The guard
   enforces:
   - **Per-scan budget ceiling: $50** (`projected = instances × hourly_rate × max_hours`).
   - **Fleet-size hard cap: 25 instances** (backstop against a fat-fingered `-i`).
   - Cost model is worst-case (whole fleet for the whole window), so reality lands under.
2. **Never raise the caps to win an argument with the guard.** If a scan can't fit $50,
   shrink the fleet, shorten runtime, or pick a cheaper `--size` — don't bump
   `AX_MAX_BUDGET_USD`. Overriding the ceiling requires explicit human sign-off.
3. **Smallest viable instance size.** Default to the provider's cheapest tier
   (e.g. DigitalOcean `s-1vcpu-1gb`/`s-1vcpu-2gb`). Bigger `--size` multiplies the whole
   fleet's burn. Use `ax sizes` deliberately, not by habit.
4. **One fleet at a time; teardown is part of the job, not a follow-up.** A scan is not
   "done" until `ax rm` has run and `ax ls` shows the instances gone. See **Teardown**.
5. **Verify the bill after deploy.** Run `ax ls` immediately after `ax fleet` and confirm
   the `$/M` total matches what you expected. If it's higher, tear down and recheck size.

> The guard makes runaway spend hard; only disciplined teardown makes it *cheap*. Both are
> required.

---

## Prerequisites (one-time — fleet mode only)

> These steps are needed ONLY for fleet (cloud) recon. If you have no cloud account, skip this
> skill entirely and run recon locally (recon-unauth Phase 0).

```bash
ax configure --setup        # configure controller + validate a cloud account
ax account-setup            # add a cloud provider profile (or: ax account <provider>)
ax build default            # bake the base image with tools via Packer (slow, one-time)
ax sizes ls                 # see sizes; pick a cheap default
ax sizes select s-1vcpu-2gb # set a small default size (provider-specific name)
```

Modules live in `~/.axiom/modules/*.json`; list them with `ax scan --list`.

### Where each kind of change belongs (image vs controller)

Two distinct surfaces — routing a fix to the wrong one wastes a rebake or has no effect:

| Change | Lives in | Apply with |
|--------|----------|------------|
| **Image** — what's *installed on each instance* (tools, wordlists like seclists `big.txt`, swap/sysctl, baked module copies) | repo `ax/openhunt-custom.json` (Packer provisioner; it `git clone`s stock `attacksurge/ax` for the base tooling + modules) | edit it, then **`ax build openhunt-custom`** (slow rebake) |
| **Module command template** — the command string `ax scan` builds (e.g. ffuf's `-u _target_/FUZZ`) | **controller** `~/.axiom/modules/<m>.json` | edit the controller module — **resolved at scan time on the controller, so an image rebake does NOT change it** |

> `axiom-scan` reads `$AXIOM_PATH/modules/<module>.json` **on the controller** to build each
> instance's command, then SSHes it out. So module-template fixes are controller-side; only
> go to `ax/openhunt-custom.json` when an instance is *missing a tool/wordlist* or you want a
> curated module set baked in. Note the controller `~/.axiom` is an upstream clone — local
> module edits there are lost on `ax update` (`git pull`); version a custom module in the repo.

---

## 1. Deploy instances

**Single box** (debug / interactive work):
```bash
ax init testy01 --region nyc3 --size s-1vcpu-2gb
```

**A fleet** (the unit of distributed scanning) — `<prefix>` names it; instances auto-number
`prefix01, prefix02, …`. `-r` round-robins across regions:
```bash
# PREFLIGHT FIRST — e.g. 10 boxes @ $0.018/hr, 6h max:
scripts/ax-budget-guard.sh -n 10 -r 0.018 -t 6   # must exit 0

ax fleet testy -i 10 -r nyc1,nyc3,fra1,sfo2
ax ls                                            # confirm count + $/M total
```

`-i/--instances <n>` is the cost multiplier — it is exactly the `-n` you pass the guard.

---

## 2. List instances (the cost dashboard)

```bash
ax ls
```

Columns: `Instance | Primary IP | Backend IP | Region | Type | Status | $/M`, with a total
`$/M` footer. `$/M` is the **monthly** price per instance. To get the hourly rate the guard
wants: `hourly = $/M ÷ 730` (or just pass `-M <$/M>` to the guard and let it convert).

Use `ax ls` to (a) verify spend right after deploy, and (b) **confirm `$0` after teardown.**

---

## 3. Run scans (distributed across the fleet)

Core syntax — `ax scan` splits the input across the fleet, runs the module on each shard in
a detached tmux session, then merges output:
```bash
ax scan <input-file> -m <module> -o <output> [extra tool args] [--spinup <n>] [--regions <csv>]
```

Recon chain example:
```bash
ax scan roots.txt     -m subfinder -o subfinder.txt
ax scan subfinder.txt -m dnsx      -o dnsx.txt
ax scan dnsx.txt      -m httpx     -o httpx.txt
ax scan httpx.txt     -m nuclei    -o nuclei.txt
ax scan httpx.txt     -m ffuf      -o ffuf.txt
ax scan ips.txt       -m nmapx --top-ports 4000 -sS --open -T4 -oA portscan --fleet <prefix>
```
> **nmap: pre-deploy the fleet and pass `--fleet <prefix>`; never `--spinup`** (see the nmap
> 0-byte gotcha below). Cap `--top-ports` at **4000** — `≥~4500` segfaults nmap 7.94 on this
> image (see the top-ports crash gotcha below). Every nmap scan then ends with the
> **output-validation gate** (§3.5) before any teardown.

> **ffuf & httpx gotchas (learned the hard way — both fail _silently_):**
> - **ffuf input MUST be scheme-qualified URLs** (`http(s)://host`) — feed it the **httpx
>   output** (`httpx.txt`), never a raw hostname list. The ffuf module builds `_target_/FUZZ`;
>   a bare `host/FUZZ` has no scheme, so ffuf errors on **every** request (`Errors: N/N`,
>   0 req/sec, duration 0:00:00) yet still **exits 0 and writes an output dir**. Looks like
>   a clean run; finds nothing because it never touched the target.
> - **Validate ffuf actually ran:** a results CSV with only the header (1 line, 0 data rows)
>   = total failure, *not* "no findings". Check `[ "$(wc -l < out.csv)" -gt 1 ]` before
>   trusting it. Axiom's `results: 1` banner counts the header line — do not trust it.
> - **httpx default output is URL-only** (no status/title). To capture them, forward flags
>   after the module: `ax scan httpx.txt -m httpx -sc -title -td -o httpx.txt`.

> **nmap & `--spinup` gotcha (learned the hard way — silent 0-byte output):**
> - **Do NOT run the nmap module with `--spinup`.** Provisioning *and* scanning in one shot
>   races the fresh instances — the remote `sudo nmap` fires before the box is scan-ready,
>   exits instantly, and writes **0-byte** `.nmap`/`.gnmap`/`.xml` with **no error**. The files
>   download fine; they're just empty. (Three real top-5000 runs lost exactly this way.)
> - **Symptom vs success (check the instance log timing):** a broken run shows
>   `72/72 done in ~11s` (~0.15 s/host — impossible for a real SYN scan); a real run shows
>   `Nmap done ... scanned in 465.65 seconds` (minutes/host) and gnmap files that are
>   **kilobytes**, not 0 bytes. **A dir full of 0-byte `-oA` files = failed scan, NOT "0 open
>   ports".** Verify byte size, not just file presence.
> - **Correct pattern — pre-deploy, prove it scans, then scan `--fleet`, verify before teardown:**
>   ```bash
>   ax fleet nmap5k -i 25 -r syd1                                    # 1. deploy FIRST (not --spinup)
>   ax ls                                                            # 2. confirm all active
>   ax exec -i nmap5k01 "sudo nmap -v -p80,443 <live-ip> -oG -; echo exit=$?"  # 3. sanity: must print "Nmap done ... N seconds" AND exit=0, not instant/empty/139
>   ax scan ips.txt -m nmapx --top-ports 4000 -sS --open -T4 -oA out --fleet nmap5k   # 4. scan the ready fleet (≤4000 — see top-ports crash gotcha)
>   find out -name '*.gnmap' -size +0c | wc -l                       # 5. VERIFY > 0 (real gnmap = KB) BEFORE teardown
>   ax rm 'nmap5k*' -f ; ax ls                                       # 6. teardown + confirm $0
>   ```

> **nmap `--top-ports ≥ ~4500` segfaults nmap 7.94 (0-byte output — a SECOND, independent
> failure mode from `--spinup`):**
> - On the Ax fleet image, `sudo nmap --top-ports 5000` (any value **≥ ~4500**) **crashes
>   nmap 7.94 deterministically** — SIGSEGV, **exit 139**, identical fault instruction pointer
>   every crash (`nmap[…]: segfault at 0 ip 0000000000506e06`), leaving **0-byte** `-oA` output.
>   Bisected on a live fleet: **`--top-ports 4000` stable, `4500`+ crashes.** Confirmed by
>   `ax exec` repro on one instance: `--top-ports 5000` → exit **139** / 0-byte;
>   `--top-ports 4000` → exit **0** / real gnmap.
> - **This is NOT the `--spinup` boot-race.** A pre-deployed, sanity-checked fleet **still**
>   produces 0-byte output at `--top-ports 5000`. Both modes leave an identical dir of empty
>   gnmap — so **when you see 0-byte nmap output, check the port count, not just `--spinup`.**
>   The three prior "lost top-5000 runs" this skill blamed on the boot-race were very likely
>   THIS crash (they all used `--top-ports 5000`).
> - **Fix — cap `--top-ports` at 4000 on this image.** If you truly need the top 5000: either
>   (a) split into two explicit `-p` ranges (an explicit `-p <ports>` list does **not** hit the
>   crash — e.g. service-detection `-sV -p 22,25,53,…` is unaffected), or (b) rebake the image
>   with a fixed nmap. The bug is specific to `--top-ports ≥ ~4500`, not to SYN scanning.
> - **Detection:** the §3.5 gate catches it regardless (0-byte gnmap → do NOT tear down); and
>   the step-5 sanity-check must assert **nmap exit code 0** on the probe host (`; echo exit=$?`),
>   not just sane timing — a `139` there is the crash ceiling, not a fluke.

- **⚠ `--spinup` can silently race the fresh instances — for ANY module.** Provisioning and
  scanning in one shot can dispatch the scan before the boxes are tool-ready, so the remote
  command returns **empty, with no error**. Proven repeatedly on nmap's `-sS`; it is a
  boot-readiness race, **not an nmap-specific bug**, so treat it as possible for every tool.
  **Default to a pre-deployed, `ax ls`-confirmed fleet + `--fleet <prefix>`.** If you must
  `--spinup`, the sanity-check (checklist step 5) and the §3.5 output-validation gate are
  non-negotiable — they're what catch a raced/empty run for any module.
- `--spinup <n>` also launches `n` instances **just for this scan** — a cost multiplier;
  **run the guard with `-n <n>` first.** A pre-deployed fleet avoids both the race and the
  spin-up/teardown churn; `ax select 'testy*'` sets which instances act.

### Horizontal vs vertical (which to pick)

| Goal | Scaling | Pattern |
|------|---------|---------|
| Scan **many hosts** fast | Horizontal — split the *target list* | `ax scan roots.txt -m puredns-bruteforce -o out` |
| Hammer **one host** with a huge wordlist | Vertical — split the *wordlist* | `ax scan bitquark-...txt -m puredns-single tesla.com -o out` |
| Per-host CPU/RAM bound (e.g. heavy nuclei) | Vertical *size* — bigger box | `ax sizes select <bigger>` (watch `$/M`) |

More boxes buys **speed, not savings** — total compute-hours stay ~flat. Scale out to beat
the clock, then tear down. See `references/scaling-and-cost.md`.

---

## 3.5. Output-validation gate (MANDATORY — runs before every teardown)

**A scan is not "done" because it exited 0 or wrote files — it's done when the output is
verified NON-EMPTY.** Every silent-failure mode in this skill (ffuf no-scheme, the
`--spinup` boot-race on **any** module, the nmap `--top-ports ≥~4500` segfault, a dropped
download) leaves a full directory of **empty** files. Tearing down
then destroys the only chance to re-pull. So gate teardown on a real byte-check, every time:

```bash
# dir output (nmap -oA): real results are kilobytes; empty = 0 bytes
[ "$(find <out> -name '*.gnmap' -size +0c | wc -l)" -gt 0 ] || echo "EMPTY OUTPUT — do NOT tear down"
# single-file output (httpx/ffuf/subfinder): >1 line (header-only = failure)
[ "$(wc -l < <out>)" -gt 1 ] || echo "EMPTY OUTPUT — do NOT tear down"
```

- **Gate fails → do NOT tear down.** Re-pull from the still-live instances (`ax sync <inst>`),
  or diagnose (the `--spinup` race? a silent module fail?), then re-scan. Tear down only once
  the byte-check passes.
- **If truly unrecoverable**, tear down anyway to stop the bill — but record the run as
  **FAILED**, never as "0 results" / "0 open ports". A dir of 0-byte files is a failure, not a
  finding.

> **Anti-orphan rule.** The process that deploys a fleet **owns its teardown.** Never deploy,
> then hand off / exit / let the driver die with the fleet still up — that strands 25 boxes
> billing per hour (a real `$144/mo` orphan happened this way when the driving agent was
> killed mid-run). If the driver might not survive (agent that can be rate-limited/killed),
> run the **whole lifecycle in one self-contained script** on a durable host — `deploy →
> scan → validate → teardown` with an **unconditional teardown** (runs even on scan timeout),
> and a hard `timeout` on the scan so it can't hang forever. `ax ls` must show `$0` at the end.

## 4. Teardown (mandatory — this is what stops the bill)

**Only after the §3.5 output-validation gate passes.** Powering off may still cost disk;
**delete to stop the meter.**
```bash
ax rm 'testy*' -f            # remove the fleet by prefix glob (no prompt)
ax ls                        # VERIFY: instances gone, $/M total back to $0
```

Other forms:
```bash
ax rm testy01 testy02 -f     # specific instances
ax rm '*' --force --multi    # NUCLEAR: remove ALL instances — use with care
```

> **⚠️ Shared account / concurrent sessions — namespace your fleet.** `ax ls` and `ax rm`
> act on the **whole cloud account**, not just your session. If another agent/session is
> scanning in the same account, a blanket `ax rm '<prefix>*' -f` (or the NUCLEAR `'*'`) will
> **delete their live fleet mid-scan**. Two sessions sharing a prefix like `ohscan*` race on
> teardown (you'll see 404-on-delete when both try). Rules:
> - **Use a unique fleet prefix per run** (e.g. `scan-<short-rand>` / a session tag), never a
>   shared default like `testy`/`ohscan`. Then your teardown glob only ever hits your boxes.
> - **Tear down by your exact prefix only.** Never blanket-`rm '*'` in a shared account.
> - Before any teardown when others may be active, confirm ownership (`ax ls` → match your
>   prefix + IPs). If you see instances you didn't create, **leave them** — they're not yours.

> If your `ax scan` build supports a post-scan cleanup flag (check `ax scan --help` for
> `--rm`/cleanup), you may append it to auto-teardown — **but still run `ax ls` to confirm.**
> The explicit `ax rm` + `ax ls` verify loop is the guaranteed teardown; never assume.

**A scan task is complete only after `ax ls` shows the fleet gone.**

---

## End-to-end checklist

1. `ax ls` — anything already running? (one fleet at a time)
2. `scripts/ax-budget-guard.sh -n <i> -r <rate> -t <max_h>` → must exit 0
3. **`ax fleet <prefix> -i <i> -r <regions>` — deploy FIRST (safe default for ANY module).**
   `--spinup` can silently race fresh instances → empty output (proven on nmap; treat as
   possible for any tool). If you must `--spinup`, steps 5 + 7 are mandatory. Use a **unique
   prefix** per run (shared-account safety).
4. `ax ls` — confirm count + `$/M` total
5. **Sanity-check one instance actually works** before committing the full run — esp. nmap:
   `ax exec -i <prefix>01 "sudo nmap -v -p80,443 <live-ip> -oG -"` must print
   `Nmap done ... N seconds`, not exit instantly/empty.
6. `ax scan <input> -m <module> [args] -o/-oA <out> --fleet <prefix>` (loop modules as needed)
7. **§3.5 OUTPUT-VALIDATION GATE — byte-check `<out>` is NON-EMPTY.** Empty → re-pull/re-scan,
   do NOT proceed. (0-byte dir = FAILED scan, never "0 results".)
8. `ax rm '<prefix>*' -f` — only after step 7 passes (or an unrecoverable-but-recorded fail)
9. `ax ls` — confirm `$0`. Only now is the job done.

> **Fragile driver? Run 3→9 as ONE self-contained script** with unconditional teardown +
> scan `timeout`, so a killed/rate-limited driver can never orphan the fleet (see §3.5
> anti-orphan rule).

---

## Reference index

| Reference | Covers |
|-----------|--------|
| [scripts/ax-budget-guard.sh](scripts/ax-budget-guard.sh) | MANDATORY preflight cost guard ($50 cap, 25-instance cap, $/M→hourly) |
| [references/ax-utility-scripts.md](references/ax-utility-scripts.md) | Full `ax`/`axiom-` script table, flags, cost-relevant scripts |
| [references/modules.md](references/modules.md) | Module system, `~/.axiom/modules`, placeholders, common tool modules, custom modules |
| [references/scaling-and-cost.md](references/scaling-and-cost.md) | Horizontal vs vertical, cost formula, per-provider rate sanity table |

> **Adapt to context.** The four-step lifecycle and the methodology are the default
> framework, not a rigid script — but the cost guardrails (§ COST GUARDRAILS) and teardown
> verification are hard requirements on every run.
