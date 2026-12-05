---
name: offensive-macos-tcc-sip
description: "macOS TCC and SIP offensive methodology — Transparency Consent and Control databases and services, FDA and privacy permission inheritance, TCC bypass patterns (Apple Events, mount tricks, responsible process), System Integrity Protection rootless.conf and entitlements, SIP bypass impact (TCC.db write, persistence in protected paths), and engagement enumeration commands. Sourced from HackTricks macos-hardening TCC/SIP chapters. Use when you have code execution on macOS but lack privacy permissions or need to understand SIP boundaries."
---

# macOS TCC & SIP

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Root ≠ full control on modern macOS. **SIP** blocks system file writes; **TCC** gates privacy data (FDA, camera, mic, screen, Apple Events). Red teams often need both UID escalation and TCC strategy.

Companion privesc: [`offensive-macos-privesc`](../offensive-macos-privesc/SKILL.md).

## Quick Workflow

1. `csrutil status`; identify SIP flags / Apple Silicon vs Intel
2. Enumerate your app's TCC grants; identify FDA / Automation / Screen Recording gaps
3. Prefer **legitimate permission inheritance** (spawn from granted parent) over DB surgery
4. If root: understand what SIP still blocks; only pursue SIP bypass with clear need
5. Never casually `csrutil disable` on corporate endpoints — detection + brick risk

---

## SIP — System Integrity Protection

Protects critical paths even from root: `/System`, `/bin`, `/sbin`, `/usr` (with listed exceptions).

```bash
csrutil status
ls -lOd /usr /usr/local /System
# restricted / sunlnk flags indicate SIP policy
```

Policy file: `/System/Library/Sandbox/rootless.conf` — lines prefixed with `*` are exceptions (e.g. `/usr/local`).

Extended attribute `com.apple.rootless` also SIP-protects individual files.

**SIP also limits:** unsigned kext load, task ports on Apple-signed procs, NVRAM mods, kernel debugging.

```bash
# Disable only from Recovery OS (not a stealth red-team move)
# csrutil disable
# csrutil enable --without debug
```

### SIP-related entitlements (bypass research)

| Entitlement | Capability |
|---|---|
| `com.apple.rootless.install[.heritable]` | Filesystem install / child inherits |
| `com.apple.rootless.kext-management` | kext_request |
| `com.apple.rootless.restricted-nvram-variables` | NVRAM |
| `com.apple.rootless.storage.TCC` | TCC storage (platform) |
| `com.apple.rootless.internal.installer-equivalent` | Broad FS |

### SIP bypass impact

With SIP bypass an attacker can:

- Write **system** `TCC.db` → grant any privacy permission
- Persist in SIP-protected LaunchDaemons
- Tamper MRT / platform components
- Ease unsigned kext load (still other barriers)

Historical class: **Migraine** (CVE-2023-32369) — Migration Assistant `rootless.install.heritable` inheritance to patch protected paths. Always version-check.

Other themes from HT: Apple-signed installer packages, creating files listed in `rootless.conf` but missing on disk, abusing heritable install entitlements.

```bash
# What is protected?
ls -lO /System/Library/LaunchDaemons | head
```

---

## TCC — Transparency, Consent, and Control

Daemon: `tccd` (system + per-user). Permissions tracked by **Bundle ID** and **Developer ID**; **inherited from parent** process.

```bash
ps -ef | grep tccd
# system: /System/Library/PrivateFrameworks/TCC.framework/Support/tccd system
```

### Databases

| DB | Path | Notes |
|---|---|---|
| System | `/Library/Application Support/com.apple.TCC/TCC.db` | SIP-protected writes |
| User | `~/Library/Application Support/com.apple.TCC/TCC.db` | Needs FDA (or equiv) to read/write |
| Location | `/var/db/locationd/clients.plist` | Location clients |

User TCC DB is also **TCC-protected for read** — Terminal without FDA cannot dump it.

```bash
# If you already have FDA (e.g. approved Terminal)
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "SELECT service,client,auth_value,auth_reason FROM access;"

sqlite3 /Library/Application\ Support/com.apple.TCC/TCC.db \
  "SELECT service,client,auth_value FROM access WHERE service='kTCCServiceSystemPolicyAllFiles' AND auth_value=2;"
```

`auth_value=2` ≈ allowed; `0` ≈ denied. `client_type` 0 = bundle ID, 1 = absolute path.

```bash
tccutil reset All com.vendor.app    # user-facing reset (not a bypass)
```

### High-value TCC services

| Service constant | Meaning |
|---|---|
| `kTCCServiceSystemPolicyAllFiles` | Full Disk Access |
| `kTCCServiceAccessibility` | Accessibility (input injection) |
| `kTCCServiceScreenCapture` | Screen Recording |
| `kTCCServiceListenEvent` / Input Monitoring | Key events |
| `kTCCServiceMicrophone` / `Camera` | AV |
| `kTCCServiceAppleEvents` | Automation / control other apps |
| `kTCCServiceSystemPolicyDownloadsFolder` | Downloads folder |

---

## Practical TCC Strategies

### 1. Inheritance (preferred)

Run payload as child of an app that already has FDA / Automation (e.g. inject into or `open` via approved Terminal, backup tools, IDEs). TCC allows child to inherit.

### 2. User-assisted grants

Prompt via legitimate APIs; Dock/app impersonation (see privesc skill) to gain FDA through social engineering — still common on engagements.

### 3. Apple Events

Control Finder/System Events to copy protected files when Automation is granted:

```bash
osascript -e 'tell application "Finder" to duplicate file "..." to folder "..."'
```

HT documents Apple Events as a frequent TCC stepping stone.

### 4. Mount / snapshot tricks

**CVE-2020-9771 class:** with FDA, mount Time Machine / APFS snapshots and read other users' data via snapshot paths. Root alone without FDA may still be TCC-blocked from some privacy paths — FDA remains the prize.

### 5. Responsible process / XPC attribution bugs

macOS attributes TCC responsibility through XNU mechanisms — historical bypasses spoof responsible PID/bundle so prompts or grants attach to the wrong client. Treat as version-specific; consult HT TCC bypasses subtree for current entries.

### 6. Direct DB write

Requires SIP bypass (system DB) or FDA (user DB). After write, restart `tccd` / relogin may be needed:

```bash
# Conceptual — only with appropriate access
# INSERT into access for kTCCServiceSystemPolicyAllFiles + your bundle
killall tccd
```

---

## Enum: What Can I Touch?

```bash
# Screen capture / mic without grant typically fails or prompts
# FDA test: try reading another app's container
cat ~/Library/Application\ Support/com.apple.TCC/TCC.db
# Permission denied → no FDA

# List apps with FDA via System Settings UI, or sqlite if permitted
```

MDM may push TCC profiles (`MDMOverrides.plist` — SIP/TCC protected). Compatibility allow lists live under platform bundles — readable, useful for understanding enterprise exceptions.

---

## SIP + TCC Interaction

```
Userland code exec
    → need privacy data? → TCC strategy (inherit / prompt / bypass)
    → need persist in /System? → SIP bypass (rare, version-bound)
Root without FDA
    → still blocked from many user privacy files by TCC
Root + SIP bypass
    → can rewrite system TCC.db → all grants
```

---

## Detection / Defender View

| Control | Notes |
|---|---|
| TCC prompts / denies | Unified logs under `tccd` |
| FDA grants | Audit enterprise config profiles |
| SIP status | Alert on Recovery boots / csrutil changes |
| Endpoint Security / TCC | Monitor sensitive service grants |

---

## Engagement Cheatsheet

```
[ ] csrutil status + SIP flags
[ ] Determine current TCC grants for foothold app
[ ] Prefer inheritance from FDA parents
[ ] Test Apple Events / Automation paths
[ ] Snapshot/FDA data access if granted
[ ] Avoid SIP disable on corp devices
[ ] Version-pin any CVE bypass claims
[ ] Map to privacy impact in report (not just root)
```

---

## Key References

- HackTricks — [macOS SIP](https://book.hacktricks.xyz/macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-sip)
- HackTricks — [macOS TCC](https://book.hacktricks.xyz/macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-tcc)
- Apple Platform Security — TCC & System Integrity Protection
- Objective See / various TCC research talks (version-specific bypasses)
