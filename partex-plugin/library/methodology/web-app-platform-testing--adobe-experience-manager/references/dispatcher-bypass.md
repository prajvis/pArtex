# AEM Dispatcher Bypass

The dispatcher (Apache httpd) is commonly used as a security layer to block requests before they reach AEM. Most dispatcher configs inspect only the request **path** and treat the URL as a flat string — missing the Sling selector and suffix structure. This is a configuration weakness; Adobe's own guidance is that the dispatcher should **not** be relied on for security (use ACLs first, then dispatcher/WAF as defence-in-depth). Read [aem-architecture-overview.md](aem-architecture-overview.md) for the URL grammar.

## CVE-2024-26029 — `form` selector → suffix-as-path forwarding

| | |
|---|---|
| Affected | AMS + CS |
| AMS fixed | 6.5.21 |
| CS fixed | 2024.5 |
| Bulletin | APSB24-28 |
| Credit | Originally LPI; submitted to Adobe as a collaboration |

### Servlet

```
@Component(service = Servlet.class)
@SlingServletResourceTypes(
    resourceTypes = "sling/servlet/default",
    selectors     = "form"
)
```

### Mechanism

When the `form` selector is present, AEM internally **forwards the suffix as the request path** — treating the suffix as the real URL path. A dispatcher rule that blocked the original path never inspects the suffix, so the blocked target is reached. The selectors also move into the forwarded path, so selector-based bugs blocked at the dispatcher can be re-triggered through the same forward.

`form` is highly flexible:
- Works on **any file extension**
- Works on **all node types**
- Works on **all existing paths**

### Example 1 — reach querybuilder past a path block

```
# Request sent (dispatcher blocks /bin/querybuilder.json directly):
/content/dam/.form.css/bin/querybuilder.json

# Internally forwarded as:
/bin/querybuilder.json
```

The `.css` extension is arbitrary filler to satisfy the URL — it consumes the extension slot; the suffix carries the real target. The leading `/content/dam/` is any path the request is allowed to reach.

### Example 2 — list nodes under /content/dam

```
# Request sent:
/site/page/.form.png/content/dam.3.json

# Internally forwarded as:
/content/dam.3.json
```

### Example 3 — re-trigger a dispatcher-blocked selector (chain with listParagraphs)

When the dispatcher blocks the `listParagraphs` selector specifically, wrap it in `form` and place the full `listParagraphs` URL in the suffix:

```
# Request sent (bypasses dispatcher block on listParagraphs):
/content/site/us/en/page.form.js/content/site/us/en/page.listParagraphs.html?itemResourceType=/libs/granite/ui/components/shell/help/about/about.jsp&limit=1

# Internally forwarded as:
/content/site/us/en/page.listParagraphs.html?itemResourceType=/libs/granite/ui/components/shell/help/about/about.jsp&limit=1
```

Query parameters survive the forward — chain any [listParagraphs](sling-selector-attacks.md) or [content-enumeration](content-enumeration.md) primitive through it.

### Fix

The `form` selector still exists, but the suffix is now validated to point at an expected resource type.

## Bypass Mutation Catalogue

When a path/selector/extension is blocked, vary these before concluding the rule holds:

| Mutation | Rationale |
|---|---|
| Wrap in `form` selector + suffix | Forwarded path skips path-only rules (CVE-2024-26029) |
| Rare extension (`.css`, `.png`, `.ico`) on the `form` selector | Per-extension WAF rules are weaker than for `.html`/`.json`; `form` ignores extension |
| Matrix params (`;a=b`) inserted in the path | Often stripped/ignored by AEM but break dispatcher regex matching |
| Extra/encoded selectors (`page.x.savedsearch.rawcontent.html`) | Selector lists the dispatcher does not anticipate |
| Trailing/encoded path tricks (`%2e`, `;`, double-encoding) | Normalization gaps between dispatcher and Sling |
| Numeric depth in DefaultGETServlet (`.1.json` vs `.infinity.json`) | A rule may block `infinity` but not numeric depth |

## Validation & Severity

- **Confirm bypass**: show the direct request blocked (dispatcher 403/404) and the wrapped request succeeding with the internal response body. Capture both `ccurl` requests.
- **Severity**: depends on what the bypass reaches. Bypass to querybuilder JCR dump or an internal XSS sink can be **P2–P1**; a bypass that only lists asset nodes is lower. The bypass amplifies whatever primitive it unlocks — rate the chained outcome.
- **Mitigation note for reports**: ACL-level fix first; dispatcher/WAF selector blocks are stopgaps, not complete mitigations. The real fix is upgrading past the patched version.
