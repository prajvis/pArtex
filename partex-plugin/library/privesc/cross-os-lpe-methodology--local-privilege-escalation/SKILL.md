---
name: local-privilege-escalation
description: "Local privesc Windows/Linux/macOS — DLL hijack, MSI repair, symlink/junction, kernel exploit (io_uring, CLFS), sudo/SUID, Print Spooler, CSRSS poisoning, ADCS cert abuse, container escape. Low-priv shell to SYSTEM/root. LPE."
tags: [worker]
---

# Local Privilege Escalation

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

Elevate from low-priv user to SYSTEM/root via DLL hijack, MSI repair abuse, junction/symlink, kernel exploit, sudo/SUID misconfig, ADCS cert abuse, container escape, more.

## Reconnaissance & Detection

- **Windows**: Process Monitor (filter: `User=SYSTEM`, `Result=NAME NOT FOUND`, `Path ends with .dll`) for missing DLL loads; `wmic product get name,identifyingnumber` for MSI; `icacls` for writable install dirs
- **Linux/macOS**: `find / -perm -4000 2>/dev/null` for SUID; `sudo -l`; `getcap -r /`; `uname -r` against CVE ranges
- **Kernel surface**: check `/proc/sys/kernel/unprivileged_bpf_disabled`, `io_uring_disabled`
- **Active Directory**: pre-created computer accounts (`UserAccountControl=4128`), ADCS templates with Client Authentication EKU, SYSVOL GPO File Preferences
- **Containers/cloud**: Docker overlay2 exposure; writable pseudo-filesystems; `readOnlyRootFilesystem` config

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|---|---|---|
| `sudo --version` 1.8.0–1.9.12p1; user has a `sudoedit` rule | Inject `--` into EDITOR/VISUAL/SUDO_EDITOR to edit arbitrary files | [sudoedit-environment-variable-injection.md](references/sudoedit-environment-variable-injection.md) |
| Solaris 10 / legacy CDE; `dtprintinfo` is setuid-root | Printer name → `popen()` cmd injection or `libXm` XPM stack overflow | [cde-setuid-exploitation.md](references/cde-setuid-exploitation.md) |
| macOS; `.pkg` installer uses `system_installd`; user can deliver PKG | TOCTOU PKG swap between signature check and extraction → SIP bypass | [macos-packagekit-sip-bypass.md](references/macos-packagekit-sip-bypass.md) |
| macOS sandboxed app can invoke Terminal.app or Launch Services | `__OSINSTALL_ENVIRONMENT` PATH injection or `--stdin` interpreter bypass | [macos-sandbox-escape.md](references/macos-sandbox-escape.md) |
| MSI-installed software present; non-admin user can trigger repair | MSI repair → SYSTEM: UI hijack, DLL hijacking, junction redirect, device map | [windows-msi-installer-lpe.md](references/windows-msi-installer-lpe.md) |
| Windows SYSTEM service creates/deletes files in user-writable path | NTFS junction redirect → arbitrary file write/delete → SYSTEM execution | [windows-privileged-service-file-operation-lpe.md](references/windows-privileged-service-file-operation-lpe.md) |
| Print Spooler running; `RestrictDriverInstallationToAdministrators`=0 | AddPrinterDriverEx DLL load, SpoolDirectory TOCTOU, shadow job junction | [windows-print-spooler-lpe.md](references/windows-print-spooler-lpe.md) |
| DLL loads return `NAME NOT FOUND` from user-writable PATH or module dir | DLL/binary search order hijacking (binary, PS module, junction, ZIP slip) | [dll-binary-search-order-hijacking.md](references/dll-binary-search-order-hijacking.md) |
| Low-integrity process can write manifests in user-writable directories | CSRSS activation context cache poisoning → privileged process DLL load | [windows-csrss-activation-context-poisoning.md](references/windows-csrss-activation-context-poisoning.md) |
| Windows; can create BLF files via `CreateLogFile()` / `ClfsCreateLogFile()` | CLFS type confusion / SignaturesOffset OOB write → arbitrary kernel write | [windows-clfs-kernel-lpe.md](references/windows-clfs-kernel-lpe.md) |
| Linux kernel 5.10–5.19; `io_uring_setup` succeeds unprivileged | io_uring identity confusion (invalid-free) or GC UAF ring spray → root | [linux-io-uring-kernel-lpe.md](references/linux-io-uring-kernel-lpe.md) |
| Linux kernel; writable sysfs attribute on HID/USB peripheral driver | User-controlled arithmetic overflow → `memcpy` stack overflow in kernel | [linux-kernel-driver-sysfs-overflow.md](references/linux-kernel-driver-sysfs-overflow.md) |
| Linux kernel; watch_queue configured, SCM_RIGHTS available, or fsconfig syscall present | watch_queue UAF, SCM_RIGHTS MSG_PEEK GC race, fsconfig integer overflow → root | [linux-kernel-memory-corruption-lpe.md](references/linux-kernel-memory-corruption-lpe.md) |
| setuid binary invokes shell/script without bash `-p`; or restricted shell environment | Env var injection (CDPATH/BASH_ENV/PS4), bundle path hijack, hardlink trick, `sed -e` escape | [setuid-restricted-shell-lpe.md](references/setuid-restricted-shell-lpe.md) |
| `sudo -l` shows logrotate, chown scripts, SUID allowlist, or group-writable service wrapper | Sudo rule abuse → crontab overwrite, recursive chown pivot, service wrapper injection | [linux-sudo-service-misconfiguration-lpe.md](references/linux-sudo-service-misconfiguration-lpe.md) |
| macOS; can deliver archive or signed PKG to user | Gatekeeper bypass: AppleDouble ACL, DER entitlements parser differential, XAR integer truncation | [macos-code-signing-bypass.md](references/macos-code-signing-bypass.md) |
| Active Directory; ADCS deployed; running as virtual account or Network Service | ADCS machine cert → PKINIT NT hash → silver ticket to SYSTEM; pre-created computer accounts; GPO file prefs | [active-directory-lpe.md](references/active-directory-lpe.md) |
| VPN client with privileged helper; config validated before passing to engine | PID reuse race, OpenVPN config TOCTOU, UNC path → NTLMv2 hash leak | [vpn-client-lpe.md](references/vpn-client-lpe.md) |
| KeePass running with accessible `KeePass.config.xml` | Trigger injection: `{CMD}` + recursive `{REF:I@I}` field references → full DB extraction | [keepass-trigger-database-extraction.md](references/keepass-trigger-database-extraction.md) |
| IBM i (AS/400) TN5250 terminal with LMTCPB or restricted initial program | ATTN key breakout, Remote Command API bypass, profile swap via QSYGETPH/QWTSETP | [ibm-i-as400-privilege-escalation.md](references/ibm-i-as400-privilege-escalation.md) |
| Windows service with permissive ACLs; Users group can modify ImagePath | Service ImagePath replacement, ProgramData trigger config, OEM batch hijack | [windows-service-misconfiguration-lpe.md](references/windows-service-misconfiguration-lpe.md) |
| Privileged process reads file path then acts non-atomically | TOCTOU symlink/junction race → redirect writes to arbitrary target | [toctou-symlink-race-lpe.md](references/toctou-symlink-race-lpe.md) |
| Docker host with `docker cp`/commit, or container with read-only root filesystem | Docker overlay2 capability traversal, DDexec/DDsc in-memory exec, dynamic linker bypass | [container-lpe-hardening-bypass.md](references/container-lpe-hardening-bypass.md) |
| Windows: writable PATH dir, NTLM auth to local service, or GPO File Preferences in SYSVOL | NTLM reflection, StorSvc DLL hijack, GPO file write → SYSTEM | [windows-ntlm-reflection-dll-hijack-gpo-lpe.md](references/windows-ntlm-reflection-dll-hijack-gpo-lpe.md) |
| GCP instance with OS Login; `lxd`, `docker`, or `adm` group assigned | LXD/Docker container escape or DHCP metadata hijack via adm log access | [gcp-oslogin-lxd-docker-dhcp-metadata-lpe.md](references/gcp-oslogin-lxd-docker-dhcp-metadata-lpe.md) |
| Password manager uses Windows DPAPI; domain admin or local process access | DPAPI backup key export + offline decrypt, or `CredEnumerateW` biometric key extraction | [dpapi-credential-extraction-password-manager.md](references/dpapi-credential-extraction-password-manager.md) |
| Linux with `command-not-found` Snap suggestions; ~26% APT coverage gap for target command | Register malicious snap claiming common command name → auto-recommended to users | [snap-package-suggestion-command-squatting-lpe.md](references/snap-package-suggestion-command-squatting-lpe.md) |
| Squirrel/NuGet `update.exe` or `squirrel.exe` present in `%LOCALAPPDATA%\<App>\` | `update.exe --update <url>` downloads attacker NuGet package, extracts and runs squirrel.exe | [squirrel-nuget-update-lolbin-code-execution.md](references/squirrel-nuget-update-lolbin-code-execution.md) |
| Windows Autopilot OOBE or imaging workflow in progress; console or KVM access | Shift+F10 during OOBE spawns SYSTEM `cmd.exe` | [windows-autopilot-oobe-shiftf10-lpe.md](references/windows-autopilot-oobe-shiftf10-lpe.md) |
| macOS/iOS root process; ramdisk device node accessible | XNU `mdevrw` lacks bounds check → arbitrary kernel read/write via `read()`/`write()` on device | [xnu-ramdisk-arbitrary-kernel-readwrite.md](references/xnu-ramdisk-arbitrary-kernel-readwrite.md) |
| Android with QSEE TrustZone; ION buffer allocation accessible; Widevine DRM trustlet loaded | ION buffer overlap corrupts TEE whitelist → kernel R/W via Widevine encrypt/decrypt primitive | [trustzone-ion-buffer-overlap-kernel-readwrite.md](references/trustzone-ion-buffer-overlap-kernel-readwrite.md) |
| Windows AppContainer or restricted process; named pipe accessible | NPFS `ushort` integer overflow → pool corruption → AppContainer sandbox escape | [npfs-integer-overflow-named-pipe-sandbox-escape.md](references/npfs-integer-overflow-named-pipe-sandbox-escape.md) |
| Local admin; domain users logged in via WinRM/SMB (impersonation tokens present) | Enum all SYSTEM-level tokens via `NtQuerySystemInformation` → impersonate domain admin | [windows-token-manipulation-ad-without-lsass.md](references/windows-token-manipulation-ad-without-lsass.md) |
| AV/EDR product with named pipe IPC; crash handler writes to user-visible paths | Null deref crash → crash handler writes permissive DACL → DLL hijack chain | [named-pipe-null-deref-crash-handler-symlink.md](references/named-pipe-null-deref-crash-handler-symlink.md) |
| `cmd.exe /c` invoked with user-controlled args after `escapeshellcmd()` sanitization | Path traversal in cmd.exe argument resolution bypasses shell metacharacter filtering | [cmd-exe-path-traversal-command-hijack.md](references/cmd-exe-path-traversal-command-hijack.md) |

## Methodology

1. **Establish privilege context**: `whoami /priv` / `id` / `sudo -l`. Identify target privilege level.
2. **Enum attack surface**: use Recon checks above and [lpe-techniques-overview.md](references/lpe-techniques-overview.md) / [lpe-technique-patterns.md](references/lpe-technique-patterns.md).
3. **Pick technique from Decision Tree**: prefer reliable, lower-complexity (MSI repair, sudo misconfig, DLL hijack) before kernel exploits.
4. **Verify preconditions**: run indicator checks from chosen reference before exploit.
5. **Exploit and prove impact**: capture `whoami` before/after. Document exact commands and privilege transition.
6. **Chain and escalate**: SYSTEM/root → lateral via [windows-token-manipulation-ad-without-lsass.md](references/windows-token-manipulation-ad-without-lsass.md) or [active-directory-lpe.md](references/active-directory-lpe.md). Container root → [container-lpe-hardening-bypass.md](references/container-lpe-hardening-bypass.md).

> **Adapt to context.** Methodology is a starting framework, not rigid checklist. Use target-specific knowledge — architecture, framework, observed behaviour, prior findings — to re-prioritise, skip steps, or modify techniques. If documented techniques yield nothing, reason about target: stack, observed behaviours, untested variations. Generate and test hypotheses before concluding.

## Technique Reference Index

### Overview and Methodology
| Reference | Covers |
|-----------|--------|
| [lpe-techniques-overview.md](references/lpe-techniques-overview.md) | Core technique taxonomy, platform-specific checklist |
| [lpe-technique-patterns.md](references/lpe-technique-patterns.md) | Technique patterns: DLL hijack, RPC bypass, TOCTOU, symlink |

### Windows — Installer and Service Exploitation
| Reference | Covers |
|-----------|--------|
| [windows-msi-installer-lpe.md](references/windows-msi-installer-lpe.md) | MSI repair: UI hijack, DLL hijack, junction, device map, BYOVDLL, MotW |
| [windows-print-spooler-lpe.md](references/windows-print-spooler-lpe.md) | AddPrinterDriverEx, SpoolDirectory TOCTOU, shadow job junction |
| [windows-service-misconfiguration-lpe.md](references/windows-service-misconfiguration-lpe.md) | Service ACL misconfiguration, ProgramData polling, OEM batch hijack |
| [windows-privileged-service-file-operation-lpe.md](references/windows-privileged-service-file-operation-lpe.md) | WER/Sysmon arbitrary write/delete → junction → Config.Msi rollback |
| [windows-ntlm-reflection-dll-hijack-gpo-lpe.md](references/windows-ntlm-reflection-dll-hijack-gpo-lpe.md) | NTLM reflection, StorSvc DLL hijack, GPO file write, named pipe |

### Windows — Kernel and Low-Level
| Reference | Covers |
|-----------|--------|
| [windows-clfs-kernel-lpe.md](references/windows-clfs-kernel-lpe.md) | CLFS type confusion and OOB write → arbitrary kernel write |
| [windows-csrss-activation-context-poisoning.md](references/windows-csrss-activation-context-poisoning.md) | CSRSS activation context cache poisoning → privileged DLL load |
| [npfs-integer-overflow-named-pipe-sandbox-escape.md](references/npfs-integer-overflow-named-pipe-sandbox-escape.md) | NPFS integer overflow AppContainer escape |
| [windows-token-manipulation-ad-without-lsass.md](references/windows-token-manipulation-ad-without-lsass.md) | Token enumeration + impersonation without LSASS |
| [windows-autopilot-oobe-shiftf10-lpe.md](references/windows-autopilot-oobe-shiftf10-lpe.md) | OOBE Shift+F10 SYSTEM console during provisioning |

### Windows — Search Order, Hijacking, and Misc
| Reference | Covers |
|-----------|--------|
| [dll-binary-search-order-hijacking.md](references/dll-binary-search-order-hijacking.md) | DLL/binary search path hijack, PS module, junction DLL planting, ZIP slip |
| [toctou-symlink-race-lpe.md](references/toctou-symlink-race-lpe.md) | TOCTOU and symlink races: macOS mv, Linux /proc, GPO, theme file, AV driver |
| [named-pipe-null-deref-crash-handler-symlink.md](references/named-pipe-null-deref-crash-handler-symlink.md) | AV null deref → crash handler DACL write → DLL hijack chain |
| [cmd-exe-path-traversal-command-hijack.md](references/cmd-exe-path-traversal-command-hijack.md) | cmd.exe path traversal bypassing escapeshellcmd() |

### Linux — Kernel Exploitation
| Reference | Covers |
|-----------|--------|
| [linux-io-uring-kernel-lpe.md](references/linux-io-uring-kernel-lpe.md) | io_uring identity confusion and GC UAF ring spray → root |
| [linux-kernel-memory-corruption-lpe.md](references/linux-kernel-memory-corruption-lpe.md) | watch_queue UAF, SCM_RIGHTS GC race, fsconfig heap overflow |
| [linux-kernel-driver-sysfs-overflow.md](references/linux-kernel-driver-sysfs-overflow.md) | Kernel driver sysfs attribute buffer overflow via arithmetic |

### Linux — Sudo, SUID, and Service Misconfiguration
| Reference | Covers |
|-----------|--------|
| [sudoedit-environment-variable-injection.md](references/sudoedit-environment-variable-injection.md) | sudoedit `--` injection in EDITOR/VISUAL/SUDO_EDITOR |
| [linux-sudo-service-misconfiguration-lpe.md](references/linux-sudo-service-misconfiguration-lpe.md) | logrotate, script overwrite, SUID allowlist, group-writable wrapper |
| [setuid-restricted-shell-lpe.md](references/setuid-restricted-shell-lpe.md) | setuid env injection, bundle path hijack, hardlink, restricted shell escape |
| [gcp-oslogin-lxd-docker-dhcp-metadata-lpe.md](references/gcp-oslogin-lxd-docker-dhcp-metadata-lpe.md) | GCP OS Login group misassignment → LXD/Docker escape or DHCP hijack |

### macOS — SIP, Sandbox, and Code Signing
| Reference | Covers |
|-----------|--------|
| [macos-packagekit-sip-bypass.md](references/macos-packagekit-sip-bypass.md) | PackageKit TOCTOU, SandboxState hijack, DMG race, env var, AppleDouble ACL |
| [macos-sandbox-escape.md](references/macos-sandbox-escape.md) | `__OSINSTALL_ENVIRONMENT` PATH injection, Launch Services stdin bypass |
| [macos-code-signing-bypass.md](references/macos-code-signing-bypass.md) | Gatekeeper AppleDouble ACL, DER entitlements differential, XAR truncation |
| [xnu-ramdisk-arbitrary-kernel-readwrite.md](references/xnu-ramdisk-arbitrary-kernel-readwrite.md) | XNU ramdisk driver unchecked offset → arbitrary kernel read/write |

### Active Directory and Domain LPE
| Reference | Covers |
|-----------|--------|
| [active-directory-lpe.md](references/active-directory-lpe.md) | ADCS virtual account, pre-created computer accounts, GPO SYSVOL file prefs |

### CDE / Solaris Legacy
| Reference | Covers |
|-----------|--------|
| [cde-setuid-exploitation.md](references/cde-setuid-exploitation.md) | dtprintinfo popen() cmd injection, libXm XPM stack overflow, printer injection |

### Application and Credential Exploitation
| Reference | Covers |
|-----------|--------|
| [keepass-trigger-database-extraction.md](references/keepass-trigger-database-extraction.md) | KeePass trigger with recursive field references for full DB export |
| [dpapi-credential-extraction-password-manager.md](references/dpapi-credential-extraction-password-manager.md) | DPAPI backup key, CredEnumerateW biometric key extraction |
| [vpn-client-lpe.md](references/vpn-client-lpe.md) | VPN client PID reuse race, config TOCTOU, UNC NTLMv2 hash leak |

### Container and Cloud LPE
| Reference | Covers |
|-----------|--------|
| [container-lpe-hardening-bypass.md](references/container-lpe-hardening-bypass.md) | Docker overlay2 capability traversal, DDexec, DDsc, dynamic linker bypass |

### Mobile and Embedded
| Reference | Covers |
|-----------|--------|
| [trustzone-ion-buffer-overlap-kernel-readwrite.md](references/trustzone-ion-buffer-overlap-kernel-readwrite.md) | Android TrustZone ION buffer overlap → TEE whitelist corruption → kernel R/W |
| [ibm-i-as400-privilege-escalation.md](references/ibm-i-as400-privilege-escalation.md) | IBM i TN5250 ATTN key escape, Remote Command API, profile swap |

### Miscellaneous Techniques
| Reference | Covers |
|-----------|--------|
| [snap-package-suggestion-command-squatting-lpe.md](references/snap-package-suggestion-command-squatting-lpe.md) | command-not-found Snap squatting to distribute malicious packages |
| [squirrel-nuget-update-lolbin-code-execution.md](references/squirrel-nuget-update-lolbin-code-execution.md) | Squirrel/NuGet update.exe LOLBin for signed-binary code execution |
