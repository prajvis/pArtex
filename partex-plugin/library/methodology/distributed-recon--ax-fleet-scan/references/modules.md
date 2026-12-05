# Ax Scan Modules

Source: https://ax.attacksurge.com/fundamentals/scans/modules

A **module** tells `ax scan` how to run one tool across the fleet. Modules are JSON
files in **`~/.axiom/modules/`** containing the bash command(s) to execute. You select
one with `-m <module>` (the filename without `.json`).

List installed modules:

```bash
ax scan --list
```

## Two module types

- **Simple modules** — a bash command (loops/sub-shells allowed, as long as it is valid
  JSON). `ax scan` splits the *input file* across the fleet and runs the command on each
  instance's shard.
- **One-Shot modules** — for threading any binary/script. If the module command contains
  `_target_` or `_safe-target_`, `ax scan` runs it as a One-Shot module automatically
  (unless `--disable-oneshot`).

## Runtime placeholder variables

| Placeholder | Meaning | Supplied via |
|-------------|---------|--------------|
| `_wordlist_` | wordlist path on the instance | `-w`, `-wL`, `-wD` |
| `_config_` | config file path | `--remote-config`, `--local-config` |
| `_folder_` | folder path | remote/local folder options |
| `_target_` | expanded target list (One-Shot) | scan input |
| `_safe-target_` | safely-quoted target; replaces `_target_` unless `--unsafe` | scan input |
| `_cleantarget_` | target with `http(s)://` schemes stripped | scan input |

## Commonly shipped modules (tool ↔ `-m` name)

These wrap standard recon/scan tools. Exact inventory depends on the image baked by
`ax build`; run `ax scan --list` to see what's actually installed.

| Module | Tool | Typical use |
|--------|------|-------------|
| `subfinder` | subfinder | passive subdomain enum |
| `puredns-bruteforce` | puredns | DNS brute-force, split **targets** across fleet (horizontal) |
| `puredns-single` | puredns | DNS brute-force, split **wordlist** across fleet (vertical) |
| `dnsx` | dnsx | DNS resolution / records |
| `httpx` | httpx | HTTP probing / tech detect |
| `naabu` / `masscan` / `nmap` | naabu/masscan/nmap | port scanning |
| `nuclei` | nuclei | template-based vuln scanning |
| `ffuf` | ffuf | content / parameter fuzzing |
| `gowitness` | gowitness | screenshotting (output is a directory) |
| `gau` | gau | URL harvesting |

## Example scan invocations

```bash
ax scan roots.txt    -m subfinder -o subfinder.txt
ax scan subfinder.txt -m dnsx     -o dnsx.txt
ax scan dnsx.txt     -m httpx     -o httpx.txt
ax scan httpx.txt    -m nuclei    -o nuclei.txt
ax scan httpx.txt    -m gowitness -o screenshots-directory
ax scan ips.txt      -m nmap -p- -sV -T4 -v --open -oA portscan --spinup 10
```

- `-m <module>` selects the module; `-o <file>` is the merged output (nmap-style
  `-oG/-oX/-oA` pass straight through to nmap).
- Extra tool args after the module (`-p- -sV -T4`) are forwarded to the underlying tool.
- `--spinup <n>` launches `n` instances *just for this scan*. Treat `n` as the cost
  multiplier — run `scripts/ax-budget-guard.sh -n <n> ...` first.

## Writing a custom module (shape)

A module is JSON describing the command and output extension, e.g.:

```json
[
  {
    "command": "nuclei -l input -o output -severity medium,high,critical",
    "ext": "txt"
  }
]
```

`input` / `output` are the per-instance shard paths `ax scan` fills in. Validate JSON
before use — an invalid module silently breaks the distributed run. Keep custom modules
in `~/.axiom/modules/` and confirm with `ax scan --list`.

### ⚠️ Gotcha: extra-arg injection vs literal `|` in a module command

`ax scan`'s `add_extra_args()` (in `axiom-scan`) decides where to splice any extra CLI
args you pass (e.g. `-t 25 -maxtime 120`). Historically it **split the command on `|`**
(`IFS="|"`) and injected args after the first pipe-piece — which corrupted any command
whose `|` was *not* a real pipeline separator.

Real example that broke (this repo's earlier ffuf run): a hardened ffuf module used
`case $t in http://*|https://*)`. The injector split on that `|` and inserted
`-t 25 -maxtime 120` between `http://*` and `|https://*` →
`zsh: parse error near '-t'`, ffuf never ran, 0 findings, exit 0.

**Controller fix (applied):** `add_extra_args()` now detects **one-shot** commands
(those containing `_target_` / `_safe-target_` / `_cleantarget_`, i.e. per-target modules
run via interlace) and appends extra args at the **end** of the command, skipping the
pipe-splitting entirely. One-shot modules may therefore safely contain a `|` inside a
`case` pattern / regex / string. Non-one-shot **pipeline** modules
(`cat input | tool | tee output`) keep the original piece-injection behaviour
(args land after the tool, skipping `cat`/`tee`) — that path is byte-for-byte unchanged.

The patch lives in the controller's `~/.axiom/interact/axiom-scan` (upstream `attacksurge/ax`
code, not versioned here). `ax update` re-clones upstream and **reverts it** — a backup is
kept at `~/.axiom/interact/axiom-scan.pre-oneshot-extraargs-bak`; re-apply the one-shot
early-return after any `ax update`.

**Defensive rule (still good practice):** prefer pipe-free module commands. For scheme
alternation, **separate `case` branches**
(`case $t in http://*) u=$t;; https://*) u=$t;; *) u=https://$t;; esac`) read clearly and
are robust even on an unpatched controller. If you add a genuine pipeline, test with a
dummy extra arg before trusting arg placement.

> This repo versions a pipe-free, scheme-robust ffuf module at **`ax/modules/ffuf.json`**
> (prepends `https://` only when the target has no scheme; preserves a given scheme+port).
> Sync it to the controller (`cp ax/modules/ffuf.json ~/.axiom/modules/`) — the stock clone
> at `~/.axiom` is overwritten by `ax update`, so re-sync after updates. Always feed ffuf
> **scheme-qualified URLs** (httpx output), not raw hostnames.
