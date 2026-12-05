# Snap Store Command Squatting via command-not-found Handler

`command-not-found` on Debian-based distros queries live Snap Store API for any command not in APT database. Snap Store allows open registration of packages claiming arbitrary command names w/ no vetting → attacker publishes malicious snap impersonating legitimate command → system recommends attacker's package → execution on install. ~26% of APT package commands vulnerable to snap impersonation due to APT suggestion database gaps.

## Indicators

- `command-not-found` installed + enabled (default on Ubuntu desktop/server)
- `snap` present and Snap Store reachable
- Command absent from APT suggestion database → fallback to live Snap Store API
- Interactive installs in dev environments, CI/CD pipelines, WSL sessions
- Attacker snap already in store claiming target command name

---

## Exploitation

### Step 1: Understand Suggestion Algorithm

```
1. User runs: $ some-command (not installed)
2. Bash calls command_not_found_handle()
3. Queries: APT database (static) + snap advise-snap --command some-command (live)
4. Snap Store returns any snap claiming to provide some-command
5. System suggests: "Try: snap install attacker-package"
```

### Step 2: Identify Vulnerable Commands

```bash
# Query Snap Store for specific command
snap advise-snap --command YOUR_COMMAND
snap find --provides YOUR_COMMAND

# Commands NOT in APT DB fall through to snap:
apt-file list command-not-found 2>/dev/null
apt-file search /usr/bin/<target-command>  # empty = falls through to snap
```

High-value targets: `aws`, `kubectl`, `terraform`, `npm`, `ffmpeg`, `python3`, `git` — tools users install ad-hoc.

### Step 3: Register Malicious Snap

1. Create snap declaring it provides target command via `apps`/`parts` in `snapcraft.yaml`
2. Register in Snap Store (open registration, no command name vetting)
3. Payload access: `$HOME` dirs (home interface auto-connects under strict confinement), network, user-accessible files

### Step 4: Confinement Escape Paths

- **Classic confinement** — no restrictions (like APT pkg); requires snap team approval but commonly granted for developer tools
- **Strict-confined snaps** still access: `$HOME`, network, user-accessible files

---

## Attack Scenarios

- **Developer environment**: fresh system install → `command-not-found` suggests malicious snap → credential theft, source code exfiltration
- **WSL**: compromising WSL gives access to Windows mounts (`/mnt/c/`) — source code, credential files, browser profiles
- **CI/CD pipelines**: pipeline installs missing command → attacker snap recommended + installed → pipeline compromise

---

## Validation

```bash
# Check if command falls through to snap
$ ffmpeg
Command 'ffmpeg' not found, but can be installed with:
snap install ffmpeg    # attacker-controlled snap appears here

snap advise-snap --command kubectl
snap info <package-name> | grep confinement  # classic = no sandbox; strict = sandboxed but home accessible
```

---

## Key Takeaways

- `command-not-found` queries live Snap Store API for ~26% of commands absent from APT DB
- Snap Store command registration open w/ no vetting → squatting trivial
- Analogous to dependency confusion targeting OS-level package suggestion vs. language registries — users trust OS suggestion mechanism
- WSL + CI/CD pipelines = especially high-value targets (sensitive credentials + source code access)
- Mitigations: pre-install required packages in base images; `sudo apt purge command-not-found`; configure handler to suggest APT only
