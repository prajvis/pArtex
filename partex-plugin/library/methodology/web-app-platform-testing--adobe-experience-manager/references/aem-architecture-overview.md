# AEM Architecture Overview

Foundational model for attacking Adobe Experience Manager. Selector/suffix attacks only make sense once Sling resolution is understood.

## Flavours

| Flavour | Notes |
|---|---|
| **AMS** — Adobe Managed Services / On-Premise | Runs on Adobe-managed AWS or fully self-hosted hardware. A new LTS release replaces AMS but is the same product for testing. **Lags on patches** → primary target for spraying known core-product CVEs. |
| **Cloud Service (CS)** | SaaS AEM, originally forked from AMS, now a separate codebase with more frequent updates. **Patches quickly** → core CVEs close fast; less fruitful for spray. CS admins cannot write to executable paths (closer to a true managed CMS). |

Core product code differs between AMS and CS. Treat them as independent targets when submitting core-product bugs.

> "AEM Forms JEE" is a separate product, out of scope here.

## Deployment Topology

```
Users → [WAF] → [Dispatcher (Apache httpd)] → [Publish 1..N]   ← replication ←   [Author]
```

- **Author instance** — internal users edit content; devs push custom code. Higher-value if reachable (SSRF, vhost) because content flows from here to publish.
- **Publish instance(s)** — serve end users; usually load-balanced. Black-box testing normally hits publish.
- **Dispatcher** — Apache httpd + modules + config. Does caching, load balancing, redirects/rewrites, and a **regex security layer** that blocks requests. Separate config from AEM; **not a reliable security boundary** (see [dispatcher-bypass.md](dispatcher-bypass.md)).
- **Replication agents** — author connects to publish with configured credentials to push content on publish. Author-side credential leak → control of published content.

Both author and publish start as a **quickstart JAR** that unpacks `crx-quickstart/` to disk and boots the web interfaces. Packages (custom code, AEM Forms, updates) install as ZIPs via **CRX Package Manager** (`/crx/packmgr/`) or CI/CD.

## Technology Stack

| Component | Role | Security note |
|---|---|---|
| Apache Felix | OSGi container for JAR bundles | `/system/console` if exposed |
| Apache Jackrabbit (JCR) | Content repository — everything is nodes, stored as binary on disk, visualised as folders/files | No SQL DB; querybuilder is the search interface |
| Apache Sling | Maps HTTP request → render code via `sling:resourceType` / `sling:resourceSuperType` + selectors/suffix/extension | The routing layer the CVEs abuse |
| JSP | Legacy core pages | **NOT XSS-safe by default** — devs must sanitize programmatically |
| Sightly / HTL | Newer HTML templating | **XSS-safe by default**; disabled per-expression with `@context=unsafe` |
| Clientlibs | Bundled JS/CSS | Only `/libs` or `/apps` clientlibs can be pulled — no external/content-path JS |

## Node Model

Each node has a `jcr:primaryType`:

| Type | Purpose |
|---|---|
| `nt:folder` | Structure nodes |
| `nt:file` | File-backed code/content (JSP, HTML, JS) |
| `dam:Asset` | Top node of an asset (image/PDF/video) |
| `cq:Page` | Top node of a web page |
| `cq:PageContent` | The `jcr:content` node under a `cq:Page` |
| `nt:unstructured` | General purpose — most component nodes |

Component nodes carry `sling:resourceType` (e.g. `mysite/components/button`) pointing at the rendering script. A page renders by walking its content nodes and resolving each resourceType.

## Folder Map

| Path | Purpose | Attacker interest |
|---|---|---|
| `/libs` | Adobe core source | Internal JSP/HTL gadgets; anonymous cannot read directly but Sling can invoke |
| `/apps` | Customer source over core | Custom components; override of `/libs` |
| `/etc/packages` | Installed deployment ZIPs | **Full customer source + plaintext creds** when anonymous-readable |
| `/content` | Authored pages | Confidential docs, pre-release earnings, PII have all been found here |
| `/content/dam` | Assets | Asset enumeration |
| `/etc/clientlibs` ↔ `/etc.clientlibs` | Clientlib proxy | Legacy `/etc` read exposure red flag (see [fingerprinting-recon.md](fingerprinting-recon.md)) |

## Permission Model

- **everyone group** — every AEM user (including anonymous) is a member.
- **anonymous user** — unauthenticated requests; has everyone's perms plus its own. Author-side and publish-side anonymous perms differ.
- Some paths must stay anonymous-readable: `/libs/granite/core/content/login` (login, both tiers), `/content/*` (publish only).
- **Customer-configurable** — defaults are reasonably tight, but mis-set ACLs (e.g. anonymous read on `/etc/packages`) are the root cause of many findings.
- **Sling script resolution does NOT need ACL read** on `/apps`/`/libs` — it runs internally. This is why `listParagraphs` (invokes internal resources) and `form` (forwards suffix) reach code the anonymous user cannot read.

## Sling Resolution (the core primitive)

URL grammar with Sling additions:

```
scheme://host:port/path/filename.selector1.selector2.extension/suffix;matrix?query#fragment
```

Properties weighed when choosing render code: **path**, `jcr:primaryType`, `sling:resourceType`, **selectors**, **extension**. AEM picks the best combined match.

Order of precedence:

1. Java servlet bound to an exact path (`/bin/search`)
2. Java servlet bound by `sling:resourceType` / selector / `primaryType` (or combo) — **selector CVEs live here**
3. `sling:resourceType` → JSP/HTL in `/apps`
4. `sling:resourceType` → JSP/HTL in `/libs`
5. **DefaultGETServlet** catch-all — dumps node properties (`.infinity.json`, `.N.json`). Blocking left to dispatcher/WAF.

Attacker controls **path, selectors, extension, suffix, query, matrix**. The `jcr:primaryType` and `sling:resourceType` are fixed unless you have authoring write access (then arbitrary resourceType → see [write-path-rce.md](write-path-rce.md)).

### Selectors

Dot-segments between filename and extension. Any string is a candidate. Multiple allowed → chainable (`page.savedsearch.rawcontent.html`). Built-in selectors AEM responds to out of the box include `infinity` (DefaultGETServlet), and the vulnerable `rawcontent` / `listParagraphs` / `savedsearch` / `form`.

### Suffix

Everything after the extension starting with `/`. Usually a path:

```
/editor.html/content/site-xyz/us/en/page.html      # page being edited
/site/assetview.html/content/dam/asset.png         # asset being viewed
```

Suffix is the bypass vector for the `form` selector (suffix forwarded as the internal path).

### Matrix params

`;key=value` segments. AEM accepts but often ignores them natively; dispatcher rules frequently overlook them → useful in bypass mutation.
