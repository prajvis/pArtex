---
name: webview-and-deeplink
description: "Android WebView + deeplink/intent URI security. JavaScript bridge, deeplink routing, WebView file access, intent scheme hijacking, URI path traversal, auth token theft via DownloadListener. Use when Android WebViews, deeplinks, JavascriptInterface."
tags: [worker]
---

# WebView and Deeplink Security

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Android WebView components and deeplink/intent URI handlers are high-value attack surfaces. Exported activities loading attacker-controlled URLs into WebViews with `addJavascriptInterface` bridges can enable one-click account takeover or silent app installation. Insecure deeplink routing, unvalidated URL schemes, DownloadListener cookie attachment patterns extend attack surface to credential theft, arbitrary file download, local file disclosure.

## Reconnaissance & Detection

- Decompile APK with `jadx` or `apktool`; check `AndroidManifest.xml` for exported activities (`exported="true"` or implicit intent filters) accepting URL or deeplink parameters
- Search source for `addJavascriptInterface`, `@JavascriptInterface`, `loadUrl(`, `WebSettings.setJavaScriptEnabled(true)`, `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`
- Check for `DownloadListener` implementations — may attach cookies/auth headers to download requests triggered by attacker-controlled URLs
- Enumerate deeplink schemes: `adb shell dumpsys package <pkg> | grep -A5 "scheme"` or `aapt dump xmltree base.apk AndroidManifest.xml | grep -A5 "intent-filter"`
- For React Native apps, extract `react_native_routes.json` from APK to discover all registered deeplink routes and URL parameters
- Look for exported App Link handlers (`autoVerify=true`) forwarding to internal non-exported activities — bypass intent filter restrictions

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|------------------------|-----------|-----------|
| Exported activity loads URL from intent extra into WebView with `addJavascriptInterface` | Deeplink → JS bridge abuse for app install or ATO | [deeplink-webview-javascript-bridge-exploitation.md](references/deeplink-webview-javascript-bridge-exploitation.md) |
| App Link redirect handler forwards `url=` param to internal non-exported WebView activity | Redirect bypass → JS bridge method invocation | [deeplink-webview-javascript-bridge-exploitation.md](references/deeplink-webview-javascript-bridge-exploitation.md) |
| WebView loads URLs from intents without scheme whitelist; `javascript:` not blocked | Intent-supplied `javascript:` URI → WebView XSS | [webview-javascript-uri-xss.md](references/webview-javascript-uri-xss.md) |
| WebView embeds iframe content; `setSupportMultipleWindows(false)` (default) | Cross-origin UXSS via `window.open("javascript:...")` from iframe | [webview-javascript-uri-xss.md](references/webview-javascript-uri-xss.md) |
| React Native app with deeplink routes file in APK; routes accept `url`/`adPreviewUrl`/similar params | APK route enumeration → XSS, open redirect, LFI | [deeplink-webview-xss-lfi-apk-route-enumeration.md](references/deeplink-webview-xss-lfi-apk-route-enumeration.md) |
| Exported activity with "forward_to"/"redirect" extras starting arbitrary components | Intent forwarding to unexported activities → file theft | [android-unexported-component-access-intent-forwarding.md](references/android-unexported-component-access-intent-forwarding.md) |
| Deeplink handler fetches external URL without file-type or domain validation | Arbitrary file download via deeplink `href` parameter | [deeplink-arbitrary-file-download-unvalidated-url.md](references/deeplink-arbitrary-file-download-unvalidated-url.md) |
| Exported WebView activity + `DownloadListener` attaching cookies to all download requests | Deeplink → forced download → auth cookie exfiltration | [android-webview-downloadlistener-auth-token-theft.md](references/android-webview-downloadlistener-auth-token-theft.md) |
| App runs local HTTP file-sharing server; server returns 200 for non-existent paths | Auth bypass via 404-as-200 → arbitrary file enumeration and download | [android-file-sharing-server-auth-bypass-arbitrary-file-download.md](references/android-file-sharing-server-auth-bypass-arbitrary-file-download.md) |
| Email/messaging app renders HTML in WebView; `<iframe>` tags not stripped; `<script>` tags filtered | Stored XSS via `<iframe src="javascript:...">` bypass | [android-webview-email-stored-xss-iframe-javascript-scheme.md](references/android-webview-email-stored-xss-iframe-javascript-scheme.md) |
| App downloads files via exported intent handler using `getLastPathSegment()` for filename; uses Google Play Core splitcompat | Path traversal → malicious `.so` written to splitcompat → RCE | [android-path-traversal-getlastpathsegment-splitcompat-rce.md](references/android-path-traversal-getlastpathsegment-splitcompat-rce.md) |

## Methodology

1. **Enumerate exported components** — decompile APK, scan `AndroidManifest.xml` for exported activities/services/receivers; list all custom URI schemes and App Link domains
2. **Map URL entry points** — identify every code path where intent extra, deeplink parameter, or URL passed to `loadUrl()`, `DownloadManager`, `WebView`, or file write operation
3. **Check WebView security settings** — look for `addJavascriptInterface`, `setSupportMultipleWindows`, `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`; test `javascript:` and `file://` URI loading
4. **Test deeplink routing** — trigger exported activities with ADB (`adb shell am start -d "scheme://..."`); probe intent forwarding extras; enumerate React Native routes from APK for URL-accepting parameters
5. **Exploit highest-impact surface first** — JS bridge methods enable RCE/ATO (P1–P2); path traversal to splitcompat is P1; file download chains are P2; XSS without bridge access is P3
6. **Demonstrate real impact** — call bridge methods to perform authenticated actions, exfiltrate tokens, install packages; or show actual data retrieved; don't stop at confirming reflection
7. **Document one-click PoC** — construct web page delivering deeplink/intent URI and producing measurable result (token received on attacker server, app installed, file downloaded)

> **Adapt to context.** Methodology is preferred starting framework, not rigid checklist. If you have target-specific knowledge — architecture, framework, observed behaviour, prior findings — use that context to re-prioritise, skip irrelevant steps, or modify techniques. If documented techniques and references yield no results, step back and reason about target: what is its specific tech stack, what unusual behaviours have you observed, what untested attack variations could apply to this vuln class? Generate and test those hypotheses before concluding.

## Technique Reference Index

### JavaScript Bridge & WebView URL Injection

| Reference | Covers |
|-----------|--------|
| [deeplink-webview-javascript-bridge-exploitation.md](references/deeplink-webview-javascript-bridge-exploitation.md) | Deeplink-triggered WebView JS bridge abuse — app install and ATO variants |
| [webview-javascript-uri-xss.md](references/webview-javascript-uri-xss.md) | javascript: URI XSS via intent-loaded WebView and UXSS via iframe window.open() |

### Deeplink Routing & Intent Abuse

| Reference | Covers |
|-----------|--------|
| [deeplink-webview-xss-lfi-apk-route-enumeration.md](references/deeplink-webview-xss-lfi-apk-route-enumeration.md) | APK route enumeration to find URL-accepting deeplinks → XSS, LFI |
| [deeplink-arbitrary-file-download-unvalidated-url.md](references/deeplink-arbitrary-file-download-unvalidated-url.md) | Deeplink handler with unvalidated URL → arbitrary file download and execution |
| [android-unexported-component-access-intent-forwarding.md](references/android-unexported-component-access-intent-forwarding.md) | Intent forwarding via exported activity to reach unexported components |

### Credential & Token Theft

| Reference | Covers |
|-----------|--------|
| [android-webview-downloadlistener-auth-token-theft.md](references/android-webview-downloadlistener-auth-token-theft.md) | DownloadListener cookie attachment → auth token exfiltration via deeplink |
| [android-webview-email-stored-xss-iframe-javascript-scheme.md](references/android-webview-email-stored-xss-iframe-javascript-scheme.md) | Stored XSS in email WebView via iframe javascript: scheme + phone-link re-parse |

### Path Traversal & File Access

| Reference | Covers |
|-----------|--------|
| [android-path-traversal-getlastpathsegment-splitcompat-rce.md](references/android-path-traversal-getlastpathsegment-splitcompat-rce.md) | URI path traversal bypassing getLastPathSegment() → native library RCE via splitcompat |
| [android-file-sharing-server-auth-bypass-arbitrary-file-download.md](references/android-file-sharing-server-auth-bypass-arbitrary-file-download.md) | Local HTTP server 404-as-200 auth bypass → adjacent-network file enumeration and download |

## Cross-References

- [`poc-testing`](../poc-testing/SKILL.md) — host attacker WebView origin / deeplink redirect chain target.
