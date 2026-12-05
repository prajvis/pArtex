---
name: apk-firebase-scanner
description: "Scan Android APKs for Firebase misconfigs — open databases, storage buckets, auth bypass, exposed cloud functions. Use for Firebase vulns, mobile audits, google-services.json, firebaseio.com URLs, AIza API keys in decompiled APK."
argument-hint: [apk-file-or-directory]
disable-model-invocation: true
tags: [worker]
---

# Firebase APK Security Scanner

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

Scans Android APKs for Firebase misconfigurations and hardcoded secrets by decompiling APK, extracting embedded config, probing Firebase endpoints (Realtime DB, Firestore, Storage, Auth, Cloud Functions). Successful exploitation can yield unauthenticated database access, credential theft, RCE via hardcoded internal server references.

## Reconnaissance & Detection

- Decompile APK with `apktool` or `jadx`; check for `google-services.json`, `strings.xml` entries matching `AIza[A-Za-z0-9_-]{35}`, or `firebaseio.com` URLs
- Search for hardcoded constants in `Constant.java`, `Global.java`, `Config.java`, `BuildConfig.java`
- Check `AndroidManifest.xml` for exported components, declared permissions, receiver/service/provider entries
- Run MobSF automated analysis — review "Hardcoded Sensitive Information" and "Firebase" sections
- Test Firebase Auth endpoints with extracted API key to determine what's enabled (open signup, anonymous auth, email enumeration)
- Probe Firebase database root: `https://<project-id>.firebaseio.com/.json` — non-null response = open read

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|------------------------|-----------|-----------|
| `google-services.json` or `AIza…` key in APK | Extract config, test all Firebase endpoints | [vulnerabilities.md](references/vulnerabilities.md) |
| `https://<id>.firebaseio.com/.json` returns data | Unauthenticated Realtime DB read/write | [vulnerabilities.md](references/vulnerabilities.md) |
| Firestore `/documents` endpoint returns collections | Unauthenticated Firestore access | [vulnerabilities.md](references/vulnerabilities.md) |
| Storage bucket listing returns file list | Firebase Storage enumeration + download | [vulnerabilities.md](references/vulnerabilities.md) |
| Anonymous auth endpoint returns `idToken` | Auth bypass for `auth != null` rules | [vulnerabilities.md](references/vulnerabilities.md) |
| `accounts:signUp` succeeds with arbitrary email | Open email/password signup | [vulnerabilities.md](references/vulnerabilities.md) |
| `createAuthUri` returns `"registered":true/false` | Email enumeration via Firebase Auth | [vulnerabilities.md](references/vulnerabilities.md) |
| Remote Config endpoint returns parameters | Config disclosure / hardcoded secrets in config | [vulnerabilities.md](references/vulnerabilities.md) |
| Cloud function name found in APK strings | Unauthenticated Cloud Function access | [vulnerabilities.md](references/vulnerabilities.md) |
| Constants class contains passwords, API keys, or URLs | Third-party API credential abuse or internal server access | [apk-hardcoded-secrets-exposed-endpoint-discovery.md](references/apk-hardcoded-secrets-exposed-endpoint-discovery.md) |
| IP address literals or `http://` URLs in decompiled source | Internal server enumeration → admin path → RCE | [apk-hardcoded-secrets-exposed-endpoint-discovery.md](references/apk-hardcoded-secrets-exposed-endpoint-discovery.md) |
| `firebaseio.com` URL in source + `/.json` returns data | Public Firebase DB via URL extracted from APK | [apk-hardcoded-secrets-exposed-endpoint-discovery.md](references/apk-hardcoded-secrets-exposed-endpoint-discovery.md) |
| `FLAG_SECURE` set only on Activity, not dialogs/toasts | Screen recording captures credentials from unprotected UI components | [android-flag-secure-misuse-screen-capture-credential-leak.md](references/android-flag-secure-misuse-screen-capture-credential-leak.md) |
| Target device runs Android 8.0–9.0 with NFC enabled | NFC Beam bypasses Install Unknown Apps restriction (CVE-2019-2114) | [nfc-beam-install-unknown-apps-bypass-cve-2019-2114.md](references/nfc-beam-install-unknown-apps-bypass-cve-2019-2114.md) |
| Firebase config found in web page source or JS bundles (no APK needed) | Web-based Firebase endpoint testing without APK decompilation | [firebase-web-security-testing.md](references/firebase-web-security-testing.md) |
| `/__/firebase/init.json` returns config on Firebase Hosting site | Firebase Hosting config disclosure — extract projectId and API key from web | [firebase-web-security-testing.md](references/firebase-web-security-testing.md) |
| `identitytoolkit.googleapis.com` signUp endpoint returns `idToken` without credentials | Anonymous auth enabled — use token to bypass `auth != null` security rules | [firebase-web-security-testing.md](references/firebase-web-security-testing.md) |

## Methodology

1. **Obtain and decompile APK** — `adb pull`, APK mirror download, or provided file. Decompile with `apktool d target.apk -o decompiled/` and `jadx -d output/ target.apk`.
2. **Extract Firebase config** — locate `google-services.json`, search `res/values/strings.xml` and `assets/` for `AIza` keys and `firebaseio.com` URLs. Run `{baseDir}/scanner.sh` for automated extraction and testing.
3. **Scan for hardcoded secrets** — grep constants files for credentials, internal IPs, API URLs. Run MobSF "Hardcoded Sensitive Information" section. Cross-reference discovered internal paths against production domains.
4. **Test Firebase Auth endpoints** — probe open signup, anonymous auth, email enumeration using extracted API key. If anonymous auth returns token, use it to test database/storage rules.
5. **Test database and storage** — hit `/.json` (Realtime DB), `/documents` (Firestore), `/o` (Storage) endpoints unauthenticated and with any obtained tokens. Enumerate common collection names.
6. **Test Cloud Functions** — enumerate function names from APK strings, test each region with GET/POST. Check callable functions with `{"data":{}}`.
7. **Escalate and document** — for hardcoded IPs, pivot discovered paths to production endpoints; for open databases, download sample records to demonstrate data exposure; capture clean PoC requests/responses for report.

> **Adapt to context.** Methodology = starting framework, not rigid checklist. Target-specific knowledge (architecture, framework, observed behaviour, prior findings) overrides — re-prioritise, skip, or modify techniques. If documented techniques yield nothing, step back: target's tech stack, unusual behaviours observed, untested attack variations for this vuln class? Generate and test those hypotheses before concluding.

## Technique Reference Index

### Firebase Vulnerability Patterns

| Reference | Covers |
|-----------|--------|
| [vulnerabilities.md](references/vulnerabilities.md) | All Firebase vuln classes: Auth, Realtime DB, Firestore, Storage, Cloud Functions, Remote Config, API key misuse, insecure rules patterns |
| [firebase-web-security-testing.md](references/firebase-web-security-testing.md) | Web-focused Firebase testing without APK: config discovery from page source/JS/hosting, REST API testing for all Firebase services, anonymous auth escalation, JWT inspection |

### APK Static Analysis Techniques

| Reference | Covers |
|-----------|--------|
| [apk-hardcoded-secrets-exposed-endpoint-discovery.md](references/apk-hardcoded-secrets-exposed-endpoint-discovery.md) | Hardcoded third-party API creds, internal IPs leading to RCE, Firebase URL + unauth API discovery |

### Android Platform Vulnerabilities

| Reference | Covers |
|-----------|--------|
| [android-flag-secure-misuse-screen-capture-credential-leak.md](references/android-flag-secure-misuse-screen-capture-credential-leak.md) | FLAG_SECURE gaps in dialogs/toasts enabling screen capture credential theft |
| [nfc-beam-install-unknown-apps-bypass-cve-2019-2114.md](references/nfc-beam-install-unknown-apps-bypass-cve-2019-2114.md) | NFC Beam bypasses Android 8–9 sideloading restriction (CVE-2019-2114) |

## Resources

- **Scanner script:** `scripts/scanner.sh` — automated APK decompilation, Firebase config extraction, endpoint testing
