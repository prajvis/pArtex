# AEM XSS Gadgets (Post-Auth & Client-Side)

XSS in AEM comes from two layers: server-side template choices (JSP vs HTL) and client-side library sinks. The high-value post-auth attack is **author → admin**: a low-privilege content author who can create nodes chains built-in core-component features into XSS that fires in an admin's session. Adobe pays for these. Read [aem-architecture-overview.md](aem-architecture-overview.md) for the node/resourceType model.

## Server-side template safety

| Template | XSS-safe default | Notes |
|---|---|---|
| JSP | **No** | Legacy core code; devs must sanitize each field programmatically. Most missed-sanitization XSS lives here. |
| Sightly / HTL | **Yes** | Auto-escapes by context. Disabled per-expression with `@context=unsafe`. |

When auditing custom `/apps` or core `/libs` templates, grep HTL for `@context='unsafe'` / `@context=unsafe` and JSP for unescaped `<%= %>` / `out.print` of request data.

## Author → admin component gadgets

Core components must be generic to serve every customer, so they expose features that double as injection sinks:
- Arbitrary **classes**, **ids**, **data-attributes** on buttons/containers/images
- Ability to include **clientlibs** (JS) on a page — restricted to `/libs` or `/apps`-defined libraries, **not** external or content-path JS

A malicious author treats every such feature as a gadget. Method:

1. Build a node with `sling:resourceType` pointing at a **vulnerable core component** (e.g. one of the queries-by-result / statistics JSPs, or any component with an unescaped attribute like a `label`).
2. Set the vulnerable property (e.g. the `label` field) to the payload.
3. Render the page → XSS executes in whoever views it (often an admin reviewing authored content).
4. Combine gadgets like a CSP-bypass mutation chain: HTML element + attribute that triggers a sink already present on the page. Reference Johan Carlsson-style "element + attribute → mutation" cataloguing.

Also reachable as gadgets: redirect components, included clientlib sinks, any core component you can point a node at. Compile a per-version list of vulnerable core components from Green Jam's AEM CVE catalogue (greenjam.co.uk/cves) and test which the target ships.

## Client-side XSS gadgets (encountered on AEM and elsewhere)

These are general client-side primitives that recur on AEM front-ends and customer implementations. Useful when you have HTML/attribute injection but no direct script execution.

### moment.js format injection

`moment.js` (common date library, now deprecated) supports literal text in a format string via **square brackets**. When both the date value and the **format** are user-controlled and the result is written to HTML, inject a payload inside `[...]`:

```js
// vulnerable pattern: moment(userDate).format(userFormat) → innerHTML
// format containing bracketed literal emits arbitrary string:
?date=2026-01-01&format=[<img src=x onerror=alert(document.domain)>]
```

The bracketed literal is emitted verbatim as a "label" → XSS. Controlling the **format** alone (with any valid date) is enough.

### jQuery `.text()` / `textContent` re-decode

Sanitizing with DOMPurify then reading the element back with `jQuery.text()`, `.textContent`, or an input's `.value` **HTML-decodes** the sanitized content — turning encoded entities back into live markup that, if re-inserted into the DOM, executes:

```js
// sanitized then re-read as text, then re-inserted:
var clean = DOMPurify.sanitize(input);   // &lt;img ...&gt;
el.innerHTML = clean;
var t = $(el).text();                    // <img src=x onerror=...>  (decoded!)
otherEl.innerHTML = t;                   // XSS
```

Payload: submit `<img src=x onerror=alert(document.domain)>` (optionally with a closing tag). Any path that takes the text/value representation of previously-escaped content and re-inserts it into the DOM fires.

### `new URL()` hostname + pathname JS-URI

When code validates a user URL by checking `new URL(u).hostname === 'example.com'` (and sometimes `pathname.startsWith('/...')`) before `window.open(u)`, a `javascript:` URI satisfies both checks because `//` after the scheme is a comment in JS context and the parser still populates `hostname`/`pathname`:

```js
// passes hostname===example.com AND pathname===/path, runs as JS via %0a:
javascript://example.com/path%0aalert(document.domain)
```

`new URL()` populates `host`, `hostname`, `pathname`, `port`, `search`, `searchParams` for a `javascript:` URI — any allowlist built on those fields is bypassable. The `%0a` (newline) breaks out of the `//` comment to run the payload.

## Validation & Severity

- **Confirm**: payload executes in a victim browser context. For author→admin, demonstrate with two accounts (low-priv author injects, admin session executes). For client-side gadgets, show the source sink and a working PoC URL.
- **Severity**: admin-context stored XSS (author→admin) is high impact — typically **P2**, **P1** when it yields admin session/account takeover. Reflected client-side gadget XSS is usually **P3–P2**. Classify with `vulnerability-rating`.
- Post-auth core-component XSS is reportable to Adobe directly (shipped insecure-by-default); customer-implementation XSS goes to the tenant's program.
