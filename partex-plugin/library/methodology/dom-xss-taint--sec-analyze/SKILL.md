---
name: sec-analyze
description: "DOM XSS discovery via JS taint analysis. Downloads JS bundles, finds user sources (location, postMessage, document.referrer), traces flow to sinks (innerHTML, eval, document.write), generates PoC. Use for DOM XSS in SPAs + JS-heavy targets."
tags: [worker]
---

# DOM XSS Taint Analysis — Source-to-Sink Vulnerability Discovery

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**


Structured methodology for finding DOM-based XSS by tracing user-controlled data (sources) through JavaScript code to dangerous output points (sinks). Unlike reflected/stored XSS, DOM XSS never touches server — vuln lives entirely in client-side code, invisible to server-side scanners.

---

## Reconnaissance & Detection

### JavaScript Bundle Collection

Before taint analysis, collect all JavaScript executed by target:

1. **Passive collection** — Browse app through Caido, log all `.js` responses
2. **Source map discovery** — Check for `.js.map` files by appending `.map` to every JS URL; check `sourceMappingURL` comments at end of bundles
3. **Webpack chunk enumeration** — App uses webpack → look for `webpackJsonp` or `self["webpackChunk"]` patterns; enumerate chunk IDs sequentially (0.js, 1.js, ..., or content-hashed names from manifest)
4. **Lazy-loaded modules** — Trigger all app routes + features to force loading of code-split bundles

### Quick Taint Indicators

Before deep analysis, scan for high-probability patterns:

| Pattern in JS Source | Likely Source → Sink | Priority |
|---|---|---|
| `location.hash` near `.innerHTML` | Hash fragment → HTML injection | Critical |
| `URLSearchParams` near `document.write` | Query param → DOM write | Critical |
| `postMessage` listener with `eval` | Cross-origin message → code exec | Critical |
| `location.href` near `$.html()` | URL → jQuery HTML injection | High |
| `document.referrer` near `.src` assignment | Referrer → resource injection | Medium |
| `window.name` near template rendering | Cross-origin data → template injection | Medium |
| `localStorage.getItem` near `innerHTML` | Stored data → HTML injection | Medium |

---

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|---|---|---|
| User input reaches `innerHTML` or `outerHTML` | Craft HTML payload with event handlers (`<img src=x onerror=...>`) | [references/dom-xss-sink-catalog.md](references/dom-xss-sink-catalog.md) |
| User input reaches `eval()`, `setTimeout(string)`, `new Function()` | Inject JavaScript expression directly | [references/dom-xss-sink-catalog.md](references/dom-xss-sink-catalog.md) |
| User input reaches `location.href` or `location.assign()` | Inject `javascript:` protocol URL | [references/dom-xss-sink-catalog.md](references/dom-xss-sink-catalog.md) |
| User input reaches `jQuery.html()` or `jQuery.append()` | Craft jQuery-compatible HTML payload | [references/dom-xss-sink-catalog.md](references/dom-xss-sink-catalog.md) |
| User input reaches `v-html` or `dangerouslySetInnerHTML` | Framework-specific HTML injection | [references/dom-xss-sink-catalog.md](references/dom-xss-sink-catalog.md) |
| Data flows through string concatenation or template literals | Trace preserving operations to final sink | [references/taint-propagation-patterns.md](references/taint-propagation-patterns.md) |
| Data flows through `JSON.parse` then property access | Re-taint on property access after parsing | [references/taint-propagation-patterns.md](references/taint-propagation-patterns.md) |
| Data enters via `postMessage` without origin check | Cross-origin source with no validation | [references/dom-xss-source-catalog.md](references/dom-xss-source-catalog.md) |
| Data enters via `location.hash` (no server round-trip) | Fragment-based DOM XSS, no server logs | [references/dom-xss-source-catalog.md](references/dom-xss-source-catalog.md) |
| Data passes through sanitizer (DOMPurify, etc.) | Test for bypass; check if sanitizer covers the sink context | [references/taint-propagation-patterns.md](references/taint-propagation-patterns.md) |

---

## Methodology

### Step 1: Collect and Prepare JavaScript Sources

1. Download all JS bundles from target (passive Caido collection + source-map / webpack enumeration per JavaScript Bundle Collection above)
2. Check every bundle for source maps — found → reconstruct original source tree
3. No source maps → run bundles through beautifier (js-beautify, Prettier)
4. Webpack bundles → extract module map, identify app modules vs vendor libraries
5. Catalog all files with line counts; prioritize app code over vendor code

### Step 2: Identify All Sources

Systematically search JavaScript for every DOM XSS source:

1. Search all `location.*` property reads (`location.href`, `location.search`, `location.hash`, `location.pathname`)
2. Search `document.URL`, `document.documentURI`, `document.referrer`, `document.baseURI`
3. Search `window.name` reads
4. Search `postMessage` event listeners (`addEventListener('message', ...)`)
5. Search `localStorage.getItem`, `sessionStorage.getItem`, `document.cookie` reads
6. Search `URLSearchParams` constructor calls
7. Search `history.state` reads
8. Search `navigator.*` property reads possibly containing attacker-influenced data
9. For each source: record file, line number, assigned variable, surrounding context

See [references/dom-xss-source-catalog.md](references/dom-xss-source-catalog.md) for full source catalog with exploitation constraints.

### Step 3: Identify All Sinks

Search for every dangerous sink in codebase:

1. **Critical sinks**: `innerHTML`, `outerHTML`, `document.write`, `document.writeln`, `eval`, `setTimeout` with string arg, `setInterval` with string arg, `new Function`
2. **Navigation sinks**: `location =`, `location.href =`, `location.assign()`, `location.replace()`, `window.open()`
3. **Attribute sinks**: `.src =`, `.href =`, `.action =`, `.data =` on DOM elements
4. **jQuery sinks**: `$.html()`, `$.append()`, `$.after()`, `$.before()`, `$.prepend()`, `$.replaceWith()`, `$.globalEval()`
5. **Framework sinks**: React `dangerouslySetInnerHTML`, Vue `v-html`, Angular `bypassSecurityTrust*`, Handlebars `{{{triple}}}`
6. **DOM API sinks**: `insertAdjacentHTML()`, `Range.createContextualFragment()`
7. Record: file, line number, sink function/property, variable consumed

See [references/dom-xss-sink-catalog.md](references/dom-xss-sink-catalog.md) for full sink catalog with payload requirements.

### Step 4: Trace Source-to-Sink Paths

For each source from Step 2:

1. Follow variable through all assignments, function calls, returns
2. Track through string operations preserving taint (concatenation, template literals, split/join, substring, slice)
3. Note operations that may break/transform taint (parseInt, JSON.parse, regex extraction, encoding functions)
4. Follow through function boundaries — source value passed as arg → trace into callee
5. Follow through async boundaries — Promise `.then()` chains, `await` expressions, callback parameters
6. Follow through framework data flow — React props, Vue reactive data, Angular bindings, Redux/Vuex state
7. Trace reaches sink from Step 3 → record complete path

See [references/taint-propagation-patterns.md](references/taint-propagation-patterns.md) for propagation patterns and taint-breaking operations.

### Step 5: Assess Exploitability

For each source-to-sink path found:

1. **Check sanitization** — Data pass through DOMPurify, custom sanitizer, encoding functions? Yes → assess whether sanitizer covers specific sink context
2. **Check validation** — Data validated against whitelist, regex, type check before sink?
3. **Check encoding behavior** — Source URL-encodes data? Sink decodes? Mismatched encoding can block/enable exploitation
4. **Determine payload constraints** — Available characters? Length limits? Sink context?
5. **Build candidate payload** — Craft payload satisfying all constraints, achieving JavaScript execution in sink context
6. **Test in browser** — Load target with crafted payload, confirm execution in browser console or via callback

### Step 6: Generate Proof of Concept

For each confirmed DOM XSS:

1. Construct minimal trigger URL or interaction sequence
2. Document source (where attacker data enters), path (how it flows), sink (where it executes)
3. Capture Caido request/response showing vulnerable page load
4. Record browser screenshot or console output showing payload execution
5. Assess impact: same-origin cookie access, session hijacking potential, CSP restrictions, SameSite cookie scope

---

## Technique Reference Index

### Source Analysis

| Reference | Description |
|---|---|
| [references/dom-xss-source-catalog.md](references/dom-xss-source-catalog.md) | Complete catalog of DOM XSS sources with exploitation constraints |

### Sink Analysis

| Reference | Description |
|---|---|
| [references/dom-xss-sink-catalog.md](references/dom-xss-sink-catalog.md) | Complete catalog of DOM XSS sinks organized by danger level |

### Data Flow Analysis

| Reference | Description |
|---|---|
| [references/taint-propagation-patterns.md](references/taint-propagation-patterns.md) | Taint propagation through JS operations, frameworks, and async patterns |

---

## Rules

1. **Collect before analyzing.** Download all JS bundles before taint analysis. Missing lazy-loaded chunk = missing vulns.
2. **Trace, don't guess.** Follow actual code path source to sink. Don't assume source reaches sink because same file.
3. **Verify in browser.** Every candidate DOM XSS confirmed with actual payload execution in browser. Static analysis alone produces false positives.
4. **Respect sanitizers.** DOMPurify or equivalent in path → don't report unless confirmed bypass for specific version + config.
5. **Route all HTTP through Caido.** Page loads + API calls during testing must go through proxy for evidence capture.
6. **Document full path.** PoC must show source, propagation path, sink — not trigger URL.
