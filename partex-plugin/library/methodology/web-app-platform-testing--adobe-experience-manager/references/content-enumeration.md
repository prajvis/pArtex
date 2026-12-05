# AEM Content & JCR Enumeration

Once a path-reachability primitive exists (direct, via `listParagraphs` `itemResourceType`, or via the `form` dispatcher bypass), AEM exposes several engines for enumerating the JCR. Read [aem-architecture-overview.md](aem-architecture-overview.md) and [dispatcher-bypass.md](dispatcher-bypass.md) first.

## QueryBuilder — `/bin/querybuilder.json`

The JCR search interface. Meant for dev/internal use; should never be anonymous-reachable. Returns matching nodes with paths, titles, excerpts. On a bad implementation it might even back a public site search.

```
# Direct (when ACL/dispatcher allow):
https://target/bin/querybuilder.json?path=/content&type=cq:Page&p.limit=100

# Via listParagraphs (CVE-2022-42351) when /bin is blocked:
https://target/content/<page>.listParagraphs.html?itemResourceType=/bin/querybuilder.json&path=/content

# Via form selector (CVE-2024-26029) when /bin path is blocked:
/content/dam/.form.css/bin/querybuilder.json?path=/content
```

Response shape:

```json
{ "success": true, "results": 10, "total": 19827, "more": false, "offset": 0,
  "hits": [ { "path": "/content/screens", "title": "Screens", "name": "screens",
              "excerpt": "...", "created": "2026-05-04 17:06:55" }, ... ] }
```

`total` reveals repository scale. Useful predicates: `path=`, `type=cq:Page|dam:Asset|nt:file`, `property=` / `property.value=`, `fulltext=`, `p.limit=`, `p.offset=`, `orderby=`.

### XML / feed variants

QueryBuilder exposes alternate output servlets returning the same data in other formats (e.g. `/bin/querybuilder.feed`, XML variants). These often have different dispatcher/nuclei coverage — try them when the `.json` form is filtered.

## DefaultGETServlet — `.infinity.json` / `.N.json` / `.xml`

The catch-all servlet dumps node properties when no other handler matches. Depth control via the selector:

```
https://target/content.1.json            # one level deep
https://target/content/dam.3.json        # three levels deep
https://target/content.infinity.json     # full recursive dump
https://target/content.xml               # legacy XML serialization of the same data
```

- The word `infinity` triggers the recursive dump; numeric selectors limit depth.
- The `.json` extension drives JSON output; `.xml` historically returns an XML equivalent (verify per version) — a content-type/extension primitive worth checking for reflected-content XSS.
- **~10k-node cap**: AEM aborts a dump that would traverse more than ~10,000 nodes. When you hit it, that node count alone is reportable evidence of over-exposure.

### Traversal strategy (avoid the cap, find the juice)

1. Start shallow: `/content.1.json` → list top folders.
2. Pick the juiciest folder (internal-looking names, non-public sites).
3. Drill: `/content/<folder>.1.json`, repeat one level at a time.
4. Stop at interesting unpublished/internal nodes; read metadata. **Do not publish or modify.**

## `/etc/packages` — source & credential leak

When the anonymous user has over-broad read (a real, customer-introduced misconfiguration), `/etc/packages` holds the deployment ZIPs:

```
https://target/etc/packages.2.json                 # list packages
https://target/etc/packages/<group>/<pkg>.zip       # download a deployment ZIP
```

A downloaded ZIP is the **full customer implementation source** plus, frequently, plaintext secrets: internal DB credentials (e.g. MySQL), API keys, IP maps of the whole architecture, "how to log in everywhere" docs. This is the highest-impact enumeration outcome — handle per ROE, do not exfiltrate beyond proof.

## Content path findings (`/content`, `/content/dam`)

Beyond code, `/content` routinely holds material that should not be public:
- Excel sheets of employees with SSNs / home addresses
- Documents marked strictly confidential
- Pre-publication earnings reports on financial-institution AEM instances (insider-trading-grade exposure)
- Plaintext usernames/passwords and full architecture IP maps

Unauthenticated users have no control over node **contents** — you are listing/reading, not writing — but reading is the impact. Enumerate `/content/dam.infinity.json` for assets; prefer node counts/paths over bulk PII download in PoCs.

## Validation & Severity

- **Confirm**: capture the `ccurl` request and the JSON/XML/ZIP response. For querybuilder, include `total` and a redacted hit sample. For `/etc/packages`, prove the listing and one package's existence — do not download/redistribute customer source beyond what proves access.
- **Minimal impact**: prove with counts and paths. A `content/dam` listing or a 10k-node-cap hit demonstrates the issue without dumping sensitive data.
- **Severity**: source/credential leak via `/etc/packages` → **P1–P2**. Confidential `/content` exposure scales with data sensitivity. Pure asset/node listing without sensitive data → lower. Classify with `vulnerability-rating`.
