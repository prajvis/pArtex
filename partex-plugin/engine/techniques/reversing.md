---
name: pentest-reversing
description: "Reverse engineering: APK/IPA/EXE unpacking, hardening detection, decompile, sensitive info extraction — signal→action quick reference"
allowed-tools: Read,Grep,Glob,Bash
---

# Reverse Engineering

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read only after the root router selects this directory. Each entry is a check hypothesis to verify; confirm applicability with current first-hand evidence before executing.

> **Background-first (§8):** every probe, scan, or tool run below SHOULD be dispatched as a background lane unless trivially short. See SKILL.md §8 for the briefing template and lane contract.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in reverse engineering and binary analysis. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: Target is APK/IPA/EXE/DLL/SO/firmware or a binary patch.

## Domain Decision Intuition

1. Determine the hardening/obfuscation level first, then choose the strategy — Bangcle/360/Tencent Legu require dedicated unpackers; decompile directly if there is no hardening
2. Binary patch Diff is the most efficient way to discover vulnerabilities — whatever the vendor fixed tells the attacker what to exploit
3. Reverse engineering is not the final goal — the goal is to extract API endpoints, hardcoded credentials, encryption keys, business logic vulnerabilities

---

## Android (APK/AAB)

### Hardening Detection and Unpacking
- **Signal**: APK file
- **Hypothesis**: The app may use hardening (Bangcle/360/Tencent Legu/ijiami/Dingxiang/NAGA/Alibaba Jaq)
- **Verify**: `apkid` detects the hardening type → choose the unpacking tool by hardening: Bangcle→FART unpacker / 360→FRIDA-DEXDump / Tencent Legu→Youpk / generic→Frida .dump_dex() → memory dump the full DEX → `jadx` decompile
- **Confirm**: Successfully extracted the complete unhardened DEX file
- **Escalate**: DEX → decompile → source code analysis

### Sensitive Info Extraction
- **Signal**: Decompiled code
- **Hypothesis**: The APK contains hardcoded API Key/Token/encryption keys/endpoint URLs
- **Verify**: `grep -rE "AKIA|AIza|sk-|api_key|secret|token|password|private|BEGIN.*KEY" jadx_output/` → JNI so library `strings lib/*.so | grep -E "http|https|api|key|token"` → traverse assets files → Firebase/Google Cloud config analysis
- **Confirm**: Found a valid API Key or hardcoded credentials
- **Escalate**: Credential verification → backend API access → privilege escalation

### JNI/SO Layer Analysis
- **Signal**: The app's critical logic is in the native layer (.so files)
- **Hypothesis**: The native layer contains encryption algorithms, signature checks, anti-debug logic
- **Verify**: `readelf -a libnative.so` symbol table analysis → `Ghidra/IDA` disassembly → Frida hook JNI functions (Java_* prefix) → dynamic debug `android_server` + IDA remote debug
- **Confirm**: Located the encryption function and key generation logic
- **Escalate**: Encryption algorithm recovery → API request signature forgery → unauthorized access

### Network Traffic Interception and API Extraction
- **Signal**: The app uses HTTPS communication, need to extract the complete API endpoints
- **Hypothesis**: HTTP traffic can be extracted via certificate pinning bypass/proxy configuration
- **Verify**: Frida script bypasses SSL Pinning → mitmproxy/Burp proxy capture → extract all API endpoints + request body format + auth header pattern → mobile APIs usually connect directly to the backend, bypassing CDN/WAF
- **Confirm**: Extracted information equivalent to full API documentation
- **Escalate**: Direct backend API access → bypass WAF → vulnerability probing

---

## iOS (IPA)

### Decrypt IPA
- **Signal**: Encrypted IPA downloaded from the App Store
- **Hypothesis**: FairPlay-encrypted binaries can be decrypted to obtain an unencrypted version
- **Verify**: Jailbroken device → `bfdecrypt`/`Clutch`/`frida-ios-dump` decrypt → export the unencrypted IPA → extract the Mach-O executable
- **Confirm**: class-dump can normally parse Objective-C class structures
- **Escalate**: Class structure analysis → method hook → logic audit

### Keychain/UserDefaults Sensitive Data Extraction
- **Signal**: iOS app uses Keychain or UserDefaults to store sensitive data
- **Hypothesis**: Keychain and UserDefaults can be dumped after jailbreak
- **Verify**: `Keychain-Dumper` dumps all Keychain entries → `plutil` parses the UserDefaults plist → extract saved Tokens/passwords/API Keys
- **Confirm**: Extracted a valid authentication Token
- **Escalate**: Token → API access → unauthorized operations

---

## Windows (EXE/DLL)

### .NET Decompile/Deobfuscation
- **Signal**: .NET PE file (mscoree/mscorlib references)
- **Hypothesis**: .NET assemblies can be decompiled; obfuscation can be handled with deobfuscation tools
- **Verify**: `Detect It Easy` identifies the obfuscator type (ConfuserEx/Obfuscar/Agile.NET) → `de4dot` deobfuscate → `dnSpy/dnSpyEx` decompile + dynamic debug → IL modification + repack
- **Confirm**: Decompiled readable C# source code
- **Escalate**: Source code audit → logic analysis → vulnerability discovery/credential extraction

### Binary Patch Diff to Reverse the Vulnerability
- **Signal**: Pre- and post-patch binary files of a product (.exe/.dll/.sys)
- **Hypothesis**: Patch Diff can reverse the fixed vulnerability
- **Verify**: Ghidriff performs function-level Diff of old/new binaries via the Ghidra ProgramAPI → 8 matcher chains match level by level → AutoPiff encodes vulnerability-fix semantic patterns with 58 YAML rules + decompilation reachability tracing score → automatically downloads pre/post-patch binaries from the Microsoft symbol server
- **Confirm**: Located the fixed function and the specific modification points
- **Escalate**: Vulnerability root cause analysis → PoC construction → exploitation

### Native Binary Reversing (C/C++/Rust)
- **Signal**: Non-.NET Windows PE file or Linux ELF
- **Hypothesis**: The binary contains auditable algorithms, keys, or protocol implementations
- **Verify**: Ghidra/IDA Pro disassembly → x64dbg/windbg dynamic debug → Frida hook key functions → symbol recovery (if applicable) → cross-reference tracing of sensitive APIs (CryptEncrypt/SendRequest/recv)
- **Confirm**: Located the critical logic (encryption/network/authentication)
- **Escalate**: Algorithm recovery → protocol analysis → crypto cracking

---

## Firmware/IoT

### Firmware Extraction and Unpacking
- **Signal**: Router/camera/IoT device firmware file (.bin/.img/.ubi/.squashfs)
- **Hypothesis**: The firmware contains file systems, config files, hardcoded credentials
- **Verify**: `binwalk -Me firmware.bin` auto extract → `unsquashfs` unpack the file system → `strings` search keywords → look for /etc/shadow /etc/passwd config files
- **Confirm**: Successfully extracted a readable file system
- **Escalate**: File system audit → backdoor/hardcoded credential discovery → device control

### U-Boot/Bootloader Analysis
- **Signal**: The device boots with U-Boot and the serial port/UART is accessible
- **Hypothesis**: The bootloader may contain undocumented backdoor commands or allow interrupting boot to enter a shell
- **Verify**: UART connection → press a key at boot to interrupt U-Boot → modify the bootargs parameter (init=/bin/sh) → single-user mode to get a root shell
- **Confirm**: Obtained root shell access
- **Escalate**: Full file system access → firmware reverse engineering → persistent backdoor

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/mobile/android-app-pentest--android-pentesting-skill` (elite, 26/30) — Comprehensive Android APK security audit with static analysis, dynamic instrumentation, source-to-sink tracing, IPC/component abuse analysis
- `library/mobile/ssl-pinning-bypass--mobile-ssl-pinning-bypass` (elite, 26/30) — Mobile SSL pinning bypass playbook. Use when intercepting HTTPS traffic from mobile applications that implement certificate pinning, public 
- `library/mobile/apk-reverse-apktool--android-reverse-engineering` (elite, 25/30) — Decompile Android APK, XAPK, AAB, DEX, JAR, and AAR files using jadx or Fernflower/Vineflower. Reverse engineer Android apps, extract HTTP A
- `library/mobile/ios-reverse-static--ios-reverse-engineering` (elite, 25/30) — Extract and analyze iOS IPA, .app bundles, Mach-O binaries, .dylib, and .framework files using ipsw, otool, strings, radare2/rizin, and Ghid
- `library/mobile/mobile-general-methodology--mobile-pentest` (elite, 25/30) — Use when pentesting an Android/iOS app — Frida 17 instrumentation, SSL-pinning & root/jailbreak bypass, Android 14/15 CA injection, exported
- `library/mobile/mobile-general-pentest--offensive-android` (elite, 24/30) — Android application penetration testing — apktool/jadx static analysis, Manifest exported components, drozer IPC abuse, Intent redirection a
- `library/mobile/android-native-lib-reversing--reversing-native-libraries` (strong, 23/30) — How to reverse engineer Android native libraries (.so files) for security analysis, malware triage, and vulnerability research. Use this ski
- `library/mobile/apk-redteam-pipeline--apk-redteam-pipeline` (strong, 22/30) — End-to-end Android APK red-team pipeline — automated APK acquisition (Play Store + apkpure + apkmirror fallback), jadx decompilation, secret
- `library/mobile/cert-pinning-bypass--performing-mobile-app-certificate-pinning-bypass` (strong, 22/30) — Bypasses SSL/TLS certificate pinning implementations in Android and iOS applications to enable traffic interception during authorized securi
- `library/mobile/crossplatform-framework-pentest--react-native-application` (strong, 22/30) — Pentest React Native Android applications. Use this skill whenever analyzing React Native apps, extracting and analyzing index.android.bundl
- `library/mobile/ios-pentest-general--ios-redteam-pipeline` (strong, 22/30) — End-to-end iOS red-team pipeline — IPA acquisition (App Store extraction, TestFlight, enterprise/ad-hoc sideload), class-dump/Hopper/Ghidra 
- `library/mobile/webview-attacks--webview-attacks` (strong, 22/30) — Android WebView security assessment and exploitation. Use this skill whenever the user mentions WebView vulnerabilities, Android app pentest
…32 more: `grep -i <keyword> library/INDEX.tsv | grep reversing.md`
