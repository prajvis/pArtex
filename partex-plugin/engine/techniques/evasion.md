---
name: pentest-evasion
description: "AV/EDR evasion: AI evasion pipeline, kernel callback removal, call stack spoofing, C2 stealth — signal→action cheat sheet"
allowed-tools: Read,Grep,Glob,Bash
---

# AV/EDR Evasion

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read only after the root router selects this directory, and only for explicit EDR/OPSEC verification tasks — do not auto-trigger broadly. Every entry is a hypothesis to verify; confirm applicability with current first-hand evidence before acting.

> **Serialization (§8):** evasion development and testing MAY run as background lanes, but payloads targeting the same host MUST NOT overlap — coordinate with the OPSEC budget.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in AV/EDR evasion and OPSEC. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: target has AV/EDR (Defender/CrowdStrike/SentinelOne/Carbon Black, etc.); the payload is detected or you must operate in a monitored environment.

## Domain Decision Intuition

1. Identify the EDR product version first — different EDRs focus on different detection areas (CrowdStrike focuses on kernel callback integrity, Defender on AMSI/ETW, SentinelOne on behavior analysis)
2. Choose the countermeasure layer bottom-up: communication stealth > behavior evasion > static evasion > kernel countermeasures. Use kernel operations only when all user-mode options fail
3. Always verify in a test environment first — EDR version differences can make some techniques fail completely

---

## Static Evasion

### AI Evasion Pipeline (Trae + Skills iteration)
- **Signal**: payload detected by AV static signatures
- **Hypothesis**: LLM source-code restructuring + a sandbox feedback loop can produce a different lossless binary every time
- **Verify**: original payload → LLM restructures the source code → automated sandbox testing (VirusTotal/GreyNoise/local EDR) → compare detection results → iterate and optimize → per-build binary diversity
- **Confirm**: sandbox detection rate drops to 0
- **Escalate**: use different variants across campaigns → reduce signature detectability

### LLVM IR Obfuscation + LLM Rule Reverse-Inference
- **Signal**: EDR YARA rules or static signature matches
- **Hypothesis**: an LLM analyzing AV YARA rules can reverse-infer the detection features, and IR-level obfuscation bypasses them
- **Verify**: custom LLVM pass inserts bogus control flow / control-flow flattening at IR level → LLM analyzes AV YARA rules to reverse-infer detection features → LLM batch-generates variants → observe in sandbox → compare differences → infer detection logic → generate the next generation of bypass variants
- **Confirm**: variants bypass the YARA rules while keeping functionality
- **Escalate**: keep iterating → counter rule updates

### Ankou Poly Engine
- **Signal**: need different implants across multiple operations
- **Hypothesis**: a local LLM can rewrite the implant source each time, keeping functionality but changing structure
- **Verify**: Ollama/LM Studio local LLM reads the implant source → rewrites structure while keeping functionality → each compile produces a meaningfully different binary
- **Confirm**: two compiled binaries have different hashes but identical functionality
- **Escalate**: large-scale deploy → a different binary per target

### COFF Mixing (object-file-level hiding)
- **Signal**: need to hide malicious code at the compile/link stage
- **Hypothesis**: spreading malicious code across multiple COFF objects instead of a single malicious segment defeats PE structure static analysis
- **Verify**: at compile/link stage, mix malicious COFF objects with benign ones → malicious code spread across multiple COFFs → the final binary is a normal build artifact with no anomalous PE features
- **Confirm**: PE analysis tools detect no anomalous segments
- **Escalate**: supply-chain/build-time-level hiding → bypass all PE-level detection

### Egg Hunt No-Syscall On Disk
- **Signal**: AV static scans detect syscall bytes (0F 05)
- **Hypothesis**: embed random egg markers at compile time to replace syscalls, then swap in the real bytes at runtime
- **Verify**: at compile time, embed an 8-byte random egg in the syscall stub instead of 0F05 → at runtime, SW4_HatchEggs() scans the .text section and replaces eggs with real syscall bytes
- **Confirm**: the on-disk binary has no 0F05 syscall signature
- **Escalate**: combine with other bypass techniques → full evasion chain

---

## User-Mode EDR Countermeasures

### AMSI WRITE RAID (zero-VirtualProtect bypass)
- **Signal**: AMSI detects PowerShell/.NET payloads
- **Hypothesis**: the AMSI call chain contains memory entries already marked Read/Write that can be overwritten directly without VirtualProtect
- **Verify**: find the RW-marked memory entry in the AMSI call chain → overwrite AmsiScanBuffer directly → do not change any memory protection attributes → EDR cannot detect by hooking VirtualProtect → the same class of flaw exists in both clr.dll (PowerShell v5) and coreclr.dll (PowerShell v7) → bypass CFG: indirect call via guard_dispatch_icall_fptr
- **Confirm**: AMSI did not detect the malicious PowerShell script execution
- **Escalate**: AMSI bypassed → execute any PowerShell payload

### AMSI 5-Layer Composite Bypass
- **Signal**: a single AMSI bypass technique is detected
- **Hypothesis**: a multi-layer combination keeps backups when any layer fails
- **Verify**: (1) patch offset 0x14 instead of the entry point (2) zero-length buffer (3) hardware breakpoint bypass (4) DLL loading blocks DEBUG_PROCESS/NtCreateSection hooks (5) Transactional NTFS disk-load bypass
- **Confirm**: at least 1 of the 5 layers works against the current EDR version
- **Escalate**: defense in depth → even EDR updates must break through each layer one by one

### Full ETW Disablement
- **Signal**: EDR relies on ETW telemetry (almost all modern EDRs)
- **Hypothesis**: kernel callback removal of the ETW TI provider can cut off the EDR telemetry source
- **Verify**: enumerate ETW providers → find the Threat Intelligence provider registered by the EDR → use RTCore64.sys arbitrary physical memory read/write → overwrite the ETW TI provider callback pointer
- **Confirm**: EDR console stops receiving telemetry but still shows Agent online
- **Escalate**: ETW blinded → perform high-detection-risk operations

### PowerShell Evasion System
- **Signal**: PowerShell scripts blocked by triple detection: AMSI + ScriptBlock logging + CLM
- **Hypothesis**: AMSI Provider reflection patching + ScriptBlock logging bypass + CLM bypass can be combined
- **Verify**: AMSI Provider reflection patching (covers both script and assembly::load() scenarios) → ScriptBlock logging bypass → FullBypass AMSI+CLM combined bypass → get a FullLanguage-mode reverse shell
- **Confirm**: PowerShell executes arbitrary commands without producing ScriptBlock logs
- **Escalate**: unrestricted PowerShell → internal network enumeration → lateral movement

### EDR-GhostLocker (AppLocker countering EDR)
- **Signal**: EDR user-mode processes constrain operations
- **Hypothesis**: AppLocker deny rules can block the EDR user-mode analysis engine without affecting the kernel driver
- **Verify**: enumerate EDR processes → build XML AppLocker deny rules (Everyone Deny) → execute via PowerShell UTF-16LE Base64 encoding → the EDR kernel driver keeps running but the user-mode analysis engine is blocked → the management console still reports online but produces no detections
- **Confirm**: zero alerts on the EDR console after malicious operations
- **Escalate**: EDR fully blind → operate boldly

---

## Call Stack Spoofing

### Hardware Breakpoint Call Stack Spoofing (hw-call-stack)
- **Signal**: EDR detects malicious call chains via stack walkback
- **Hypothesis**: CPU debug registers can set hardware breakpoints that trigger at the target function's return address and replace the call stack
- **Verify**: set hardware breakpoints (DR0-DR3) at the target function's return address → when the breakpoint triggers, replace with a forged call chain (legitimate system DLL return addresses) → canary marks the boundary → restore the original stack after returning
- **Confirm**: EDR stack walkback sees a legitimate call chain
- **Escalate**: bypass stack-walkback-based EDR detection → perform sensitive operations

### SilentMoonwalk ROP Desync
- **Signal**: EDR analyzes the call stack to detect the EXE module base address
- **Hypothesis**: analyzing unwind info can build a desync stack that fully removes the EXE module base address
- **Verify**: analyze unwind info to build a desync stack → fully remove the EXE module base address from the stack → restore via ROP gadget when the API returns → Synthetic mode creates two fake frames linking back to the truncated stack
- **Confirm**: no EXE module base address in the stack
- **Escalate**: undetectable by stack walkback → call any Windows API

---

## Kernel-Level Countermeasures

### Kernel Callback Removal（RTCore64.sys）
- **Signal**: EDR registered process/thread/image-load/file-system/network/ETW callbacks
- **Hypothesis**: modifying the function pointer inside a callback entry (not the callback array pointer) bypasses array integrity checks
- **Verify**: load RTCore64.sys (vulnerable MSI Afterburner driver) → arbitrary physical memory read/write → overwrite the inner function pointers of 4 callback entry types with KCFG-compatible ret instructions: process/thread/image-load + MiniFilter file system + WFP network callout + ETW TI provider
- **Confirm**: all EDR callbacks disabled, but the callback array integrity check passes
- **Escalate**: EDR kernel layer fully blind → perform any operation

### BYOVD Driver-Level EDR Kill Chain
- **Signal**: need to perform high-risk operations on an EDR-protected host
- **Hypothesis**: a full attack chain can kill EDR: driver load → callback removal → ETW disable → LSASS unlock
- **Verify**: load a vulnerable signed driver (truesight.sys, etc.) → kernel read/write → kill EDR protected processes → remove kernel callbacks → disable ETW → remove LSASS protection → full chain: driver → callbacks → ETW → LSASS
- **Confirm**: successfully read LSASS memory with no EDR reaction
- **Escalate**: credential extraction → lateral movement

---

## Behavior Evasion

### Caro-Kann Two-Stage Bypass (EDR scan timing gap)
- **Signal**: EDR scans memory immediately after process creation
- **Hypothesis**: the time window between the EDR scan and malicious code execution can be exploited
- **Verify**: write encrypted malicious shellcode into a remote process RW page + inject benign self-written shellcode into the RX region → at thread creation ETWti points to the benign shellcode → Sleep until the EDR scan completes → decrypt the RW page and flip it to RX → JMP to transfer execution
- **Confirm**: EDR scan found no malicious code; subsequent execution succeeded
- **Escalate**: execute in memory the EDR already scanned → evasion

### Ekko Sleep Encryption
- **Signal**: EDR scans memory while the process sleeps
- **Hypothesis**: encrypting your own .text section during sleep makes scans find only encrypted memory (no usable signatures)
- **Verify**: RDTSC generates a random XOR key → encrypt your own .text section → waitable timer + queued APC to decrypt → sleep in an alertable state → EDR scan finds encrypted memory
- **Confirm**: EDR scan during sleep raised no alerts; normal execution after waking
- **Escalate**: long-term residency → intermittent activation

### RecycledGate Multi-Strategy SSN Resolution
- **Signal**: EDR hooks detect direct syscalls
- **Hypothesis**: multi-layer fallback strategies ensure the correct syscall number under any EDR configuration
- **Verify**: VA sorting to get SSNs + Hells Gate opcode cross-validation → SyscallsFromDisk fallback → TartarusGate detects hook patterns → HW Breakpoint fallback → pre-locate 64 syscall;ret gadgets in ntdll → RDTSC entropy to randomly pick a gadget → kernel entry RIP always inside ntdll
- **Confirm**: syscalls executed successfully without being intercepted by EDR hooks
- **Escalate**: direct syscalls → bypass all user-mode hooks

### Module Stomping PIC
- **Signal**: process injection detected by EDR due to anomalous RWX memory regions
- **Hypothesis**: PIC shellcode can be written into the memory of an already-loaded legitimate DLL, keeping the original memory protection attributes
- **Verify**: write malicious shellcode in PIC format → inject into an already-loaded legitimate DLL's memory → executes correctly no matter which module or memory region it is written into → the stomped module keeps its original memory protection attributes, avoiding being flagged as suspicious RWX
- **Confirm**: injection succeeded with no RWX memory regions
- **Escalate**: covert code execution → subsequent payload loading

---

## C2 Communication Stealth

### Dev Tunnels C2（Ouroboros）
- **Signal**: need to establish C2 with tightly controlled network egress
- **Hypothesis**: VS Code Dev Tunnels can be weaponized as C2; traffic passes through Microsoft domains with very high reputation
- **Verify**: REST management API → WebSocket relay → SSH over WebSocket → MsgPack RPC four-layer protocol stack → traffic via Microsoft-owned *.devtunnels.ms domains → using the signed binary `code --tunnel` needs no custom malware → SSH layer uses None auth + specific MAC negotiation so standard SSH detection tools cannot parse it
- **Confirm**: C2 communication works and traffic is flagged as legitimate Microsoft traffic
- **Escalate**: long-term C2 channel → multi-host control

### C2 6-Channel Stealth
- **Signal**: standard HTTPS C2 is detected or backup channels are needed
- **Hypothesis**: 6 non-standard channels each fit different scenarios
- **Verify**: (1) SharpCovertTube YouTube channel — video thumbnail QR codes carry AES-encrypted commands (2) ICMP-Ghost dynamic ICMP/DNS protocol switching — assembly-level VTable memory operations (3) DNS over HTTPS tunnel — indistinguishable from normal HTTPS (4) CDN domain fronting (5) PULSE-C2 HTTPS encryption (6) cloud function C2 (AWS Lambda/Azure Functions/GCP)
- **Confirm**: C2 communication works; IDS/firewall did not detect it
- **Escalate**: multi-channel switching → disruption resistance

### Cavern C2 7-Layer Anti-Analysis
- **Signal**: C2 sample is reverse-engineered or sandbox-detected
- **Hypothesis**: multi-layer anti-analysis techniques can fully defeat reversing/sandboxing
- **Verify**: (1) .NET Native AOT makes dnSpy/ILSpy fully useless (2) hollow export table anti-sandbox: 82 of 83 exports are traps (3) custom delimiter _;;_ bypasses standard IDS (4) DLL side-loading of legitimate WinDirStat.exe + tampered uxtheme.dll (5) hot-update persistence (6) RMM trust-chain abuse (7) AppDomain temporary residency
- **Confirm**: sandbox analysis yields no useful output; reverse tools cannot parse it
- **Escalate**: C2 long-term survival → not exposed by analysis

---

## Internal Network Tooling Evasion Development (BOF + native API)

> Core principle: spawn no cmd.exe / powershell.exe processes. All operations are done via BOF or direct Windows API calls.

### BOF（Beacon Object File）Development Methodology
- **Signal**: need to run internal network operations (information gathering/lateral movement/privilege escalation) via C2, but the C2's `execute-assembly` or `shell` commands create processes
- **Hypothesis**: BOFs execute directly inside the C2 agent process: zero process creation, zero files dropped, zero disk traces
- **Development keys**:
  - A BOF is a small C program compiled to `.o` (COFF), symbol-resolved and executed in memory by the C2 agent's BOF loader
  - Entry function `go(char* args, int len)` — no main, no CRT, no global variable initialization
  - All Windows APIs are declared via `DECLSPEC_IMPORT` dynamic linking, resolved at runtime by the BOF loader
  - Strings use `char*` stack allocation or `MSVCRT$malloc`, not global string literals
  - **Key limitation**: BOFs run on the calling thread; if that thread belongs to the agent main loop, a long-blocking BOF will cause C2 heartbeat timeout
- **Typical uses**: port scanning (ConnectEx BOF), LDAP queries (SA-LDAPCheck), file operations (ReadFile/WriteFile), credential extraction (nanodump BOF mode), registry operations, process enumeration
- **Reference**: TrustedSec CS-Situational-Awareness-BOF, ajpc500/BOFs, outflanknl/C2-Tool-Collection
- **AI blind spot**: AI knows the BOF concept but will not give the full development pattern of "use Dynamic Function Resolution instead of CRT, use stack strings instead of global strings, use the BOF loader's symbol resolution instead of static linking"

### Native API Replacements for High-Risk Commands

> EDR monitors process creation (Event ID 4688) and command-line arguments far more heavily than individual API calls. For the same piece of information, getting it via API vs via command differs in detection probability by 10x or more.

| High-risk command | Replacement API | DLL | BOF feasibility |
|---------|---------|-----|-----------|
| `whoami` / `whoami /priv` | `GetUserNameExW` + `OpenProcessToken` + `GetTokenInformation` | secur32 / advapi32 | ✅ easy |
| `netstat -ano` | `GetExtendedTcpTable` / `GetExtendedUdpTable` | IPHLPAPI | ✅ medium |
| `ipconfig /all` | `GetAdaptersAddresses` | IPHLPAPI | ✅ medium |
| `net session` | `NetSessionEnum` | netapi32 | ✅ easy |
| `net group "Domain Admins" /domain` | `NetGroupGetUsers` or LDAP `(&(objectClass=user)(memberOf=CN=Domain Admins,...))` | netapi32 / wldap32 | ✅ LDAP BOF |
| `arp -a` | `GetIpNetTable2` | IPHLPAPI | ✅ easy |
| `route print` | `GetIpForwardTable2` | IPHLPAPI | ✅ easy |
| `cmdkey /list` | `CredEnumerateW` or DPAPI `CryptUnprotectData` | credui / crypt32 | ✅ medium |
| `reg query / reg save` | `RegOpenKeyEx` + `RegQueryValueEx` / `RegSaveKeyEx` | advapi32 | ✅ easy |
| `nslookup` | `DnsQuery_W` / `DnsQueryEx` | dnsapi | ✅ medium |
| `tasklist` | `CreateToolhelp32Snapshot` + `Process32First/Next` | kernel32 | ✅ easy |
| `net view` | `NetShareEnum` / `NetServerEnum` | netapi32 | ✅ easy |
| `wmic product` | enumerate the `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` subkeys | advapi32 (registry API) | ✅ easy |
| `sc` / `schtasks` | `OpenSCManager` + `CreateService` / `ITaskScheduler` COM interface | advapi32 / taskschd | ⚠️ complex |
| `powershell` scripts | .NET Assembly loaded in memory via CLR Hosting, or executed directly as BOF | — | ✅ use BOF |

### Internal Network Toolchain Evasion Patterns

**Pattern 1: BOF everything**
- Information gathering: TrustedSec SA BOF series (enumerate users/groups/sessions/shares/registry/network)
- Lateral movement: WinRS BOF, WMI BOF (direct COM calls, no wmic.exe), scheduled task BOF
- Credential operations: nanodump BOF (LSASS dump), Seatbelt BOF (security package credentials), Rubeus BOF (Kerberos tickets)
- File operations: read/write/list directories/download/upload all via BOF

**Pattern 2: In-memory .NET assembly execution**
- Start the CLR from a BOF → `Assembly.Load(byte[])` loads the .NET assembly from memory → execute the entry point
- Advantage: you can write complex logic in C# (more productive than C BOF development) without spawning `csc.exe` / `msbuild.exe` processes
- Risk: `Assembly.Load` triggers an AMSI scan → pair with an AMSI bypass (see User-Mode EDR Countermeasures)
- Alternative: `Assembly.LoadFrom(disk_path)` bypasses AMSI memory scanning (CLR disk-load trick)

**Pattern 3: Indirect syscalls for sensitive operations**
- When you need process injection/memory operations/thread creation, avoid heavily hooked APIs like `CreateRemoteThread`
- Use SysWhispers3 / Hell's Gate / Halo's Gate to generate indirect syscall stubs → the syscall instruction sits inside ntdll → the call stack shows `ntdll.dll` instead of the attacker's EXE
- Combine with call stack spoofing (SilentMoonwalk/CallStackSpoofer) so every sensitive operation's walkback stack looks like legitimate system behavior

**Pattern 4: LOL tools + argument obfuscation**
- When a process must be created (e.g., some RDP/scheduled task operations), use LOLBAS legitimate binaries + obfuscated arguments
- Example: use `msbuild.exe` with inline task C# code instead of `powershell.exe -enc ...`
- Principle: LOL tools themselves are not blocked + obfuscated arguments evade command-line argument detection

### Internal Network Evasion Development Checklist

Confirm each item before internal network operations:
1. [ ] Information gathering: is everything done via BOF/native API with zero `cmd.exe` / `powershell.exe` processes?
2. [ ] Lateral movement: is WMI done via COM interfaces instead of `wmic.exe`? Is WinRM done via BOF instead of `winrs.exe`?
3. [ ] Credential extraction: is it done via in-memory operations (nanodump BOF) instead of `reg save` + `procdump`?
4. [ ] C2 communication: is BOF execution reused inside the agent process instead of spawning new processes with `execute-assembly`?
5. [ ] File operations: are reads/writes done via BOF `ReadFile`/`WriteFile` instead of `certutil -urlcache` / `bitsadmin`?
6. [ ] Call stack: do sensitive operations' walkback stacks return to ntdll via syscall stub + stack spoofing instead of the EXE?

---

## Telemetry Splitting and Process Splitting

> Core idea: EDR judges by collecting behavioral features from a single process. If you split malicious behavior across multiple processes, each process looks benign on its own.

### Process Forking + Operation Splitting (Divide and Conquer)
- **Signal**: EDR is highly alert to sensitive operation combinations inside a single process (e.g., VirtualAlloc + WriteProcessMemory + CreateRemoteThread)
- **Hypothesis**: spreading injection chain steps across parent/child processes works because EDR cross-process correlation is far weaker than single-process behavior analysis
- **Verify**: fork() or CreateProcess to create child processes → the parent only does VirtualAlloc → the child only does WriteProcessMemory → the grandchild only triggers execution → each process alone is a harmless single API call
- **Confirm**: EDR scores each process individually as low risk, no alerts; the injection chain executes fully
- **Escalate**: five-process split → single-process behavioral features disappear completely

### Threadless Process Injection (Entry Point Hijacking — EPI)
- **Signal**: CreateRemoteThread / NtCreateThreadEx are heavily hooked by EDR
- **Hypothesis**: modifying the target PE's entry point (AddressOfEntryPoint) can hijack the execution flow directly without creating a remote thread
- **Verify**: suspend the target process → modify the in-memory PE's OptionalHeader.AddressOfEntryPoint to point at the shellcode → resume the process → the shellcode runs naturally to completion on the main thread → or use async callbacks like RegisterWaitForSingleObject / QueueUserAPC to trigger indirectly, also without CreateRemoteThread
- **Confirm**: shellcode executed inside the target process; no CreateRemoteThread event on the EDR side; the injection is invisible
- **Escalate**: zero thread creation over the whole process lifecycle → bypass all thread-creation-based detection
- **AI blind spot**: AI knows CreateRemoteThread gets detected, but will not suggest the thread-independent code execution idea of "modify the PE entry point and let the target run to it by itself"

### SysWhispers4: Covering Windows 11 24H2 + ARM64
- **Signal**: existing syscall stubs fail on new Windows versions (Microsoft keeps adding new syscalls and changing numbers)
- **Hypothesis**: updating the syscall table to cover the latest Windows 11 24H2 and ARM64/WoW64 restores direct syscall capability
- **Verify**: use SysWhispers4 (2026.03 update) to generate all-architecture stubs for x64/x86/WoW64/ARM64 → the syscall instruction sits inside ntdll → stack walkback keeps showing ntdll → optional egg hunting (no syscall bytes on disk) + randomized gadget selection
- **Confirm**: syscalls executed successfully; stack walkback is clean; static analysis sees no syscall instructions
- **AI blind spot**: AI only knows "indirect syscalls"; it does not know the specifics of this technique on Windows 11 24H2 or ARM64 adaptation

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/evasion/waf-bypass--waf-evasion` (elite, 28/30) — Bypass Web Application Firewalls, rate limiters, IP blocks, IPS during authorized pentests. Loaded by ALL specialist agents as mandatory esc
- `library/evasion/av-edr-evasion--edr-evasion-dev` (elite, 27/30) — Auth/lab dev: Windows detection-resilience research; syscall dispatch, stack traces, sleep-state, memory permissions, ETW/AMSI telemetry tra
- `library/evasion/csp-bypass--csp-bypass` (elite, 27/30) — Bypass CSP for JS execution despite strict script-src. Covers JSONP injection, AngularJS/Vue/jQuery/Polymer gadgets, nonce theft, MathML nam
- `library/evasion/401-403-access-bypass--401-403-bypass-techniques` (elite, 26/30) — 401/403 bypass playbook. Use when encountering access-denied responses on admin panels, API endpoints, or restricted paths. Covers path mani
- `library/evasion/syscalls-unhooking--indirect-syscall-dev` (elite, 26/30) — Auth/lab dev: Windows syscall-dispatch research; SSN resolution, indirect gates, ntdll stubs, gadget scanning, stack-spoof integration.
- `library/evasion/anti-analysis-debugging--anti-debugging-techniques` (elite, 25/30) — Anti-debugging detection and bypass playbook. Use when reversing protected binaries that detect debuggers via ptrace, PEB flags, timing chec
- `library/evasion/vehicle-tracking-osint--track-planes-and-ships` (elite, 25/30) — Track aircraft and vessels from public ADS-B and AIS broadcasts using ADS-B Exchange, Flightradar24, FlightAware, MarineTraffic, VesselFinde
- `library/evasion/c2-evasion-ops--c2-evasion-methodology` (elite, 24/30) — C2框架免杀方法论：分析 C2 源码、搜索检测规则(YARA/Sigma/Snort)、逐规则分析、修改源码绕过检测。当遇到 YARA/Sigma/Snort 规则触发告警、beacon/implant 被杀软检测到时使用。第一步：确认 implant/beacon 语言和架构；
- `library/evasion/linux-restricted-env-bypass--linux-security-bypass` (elite, 24/30) — Linux security mechanism bypass playbook. Use when facing restricted bash/rbash, read-only or noexec filesystems, AppArmor, SELinux, seccomp
- `library/evasion/macos-process-injection--macos-process-injection` (elite, 24/30) — macOS process injection playbook. Use when you need to inject code into running or launching macOS processes via dylib hijacking, DYLD envir
- `library/evasion/macos-security-bypass--macos-security-bypass` (elite, 24/30) — macOS security bypass playbook. Use when targeting macOS endpoints and need to bypass TCC, Gatekeeper, SIP, sandbox, code signing, or entitl
- `library/evasion/php-disable-functions-bypass--php-bypass` (elite, 24/30) — PHP 安全特性绕过：disable_functions 和 open_basedir 限制突破。当已获取 webshell 但命令执行函数被禁用或文件操作被 open_basedir 限制时使用
…68 more: `grep -i <keyword> library/INDEX.tsv | grep evasion.md`
