# Sling Selector Attacks

Core-product selector bugs in AEM (now patched by Adobe). They reproduce across unpatched AMS tenants. All affect both AMS and CS unless noted. Read [aem-architecture-overview.md](aem-architecture-overview.md) first.

Each selector is backed by a servlet registered against `cq:Page` + selector + extension. The vulnerability is the servlet doing something unsafe with attacker-controlled input that bypasses the normal rendering safeguards.

---

## CVE-2022-30677 — `rawcontent` selector → XSS

| | |
|---|---|
| Affected | AMS + CS |
| AMS fixed | 6.5.18 |
| CS fixed | 2022.4.0 |
| Bulletin | APSB22-40 |

### Servlet

```
@Component(service = Servlet.class)
@SlingServletResourceTypes(
    resourceTypes = "cq:Page",
    selectors     = "rawcontent",
    extensions    = "html"
)
```

### Mechanism

The `rawcontent` selector strips CSS and JS from a page's HTML output (intended for exporting content to an external app for re-styling). The bug: it swapped the HTML serializer (`htmlwriter`) for one that **no longer sanitized output**, so a value that is correctly sanitized under normal rendering is emitted raw when the selector is present.

### Stored XSS (requires write access)

On an instance where the attacker can create/edit content, a value stored in any component — sanitized under normal rendering — fires as XSS when the page is requested with `.rawcontent.html`.

### Reflected XSS — version 1 (default 404 page)

The default AEM 404 reflects the requested path (sanitized). Adding `rawcontent` disables the sanitization → reflected XSS:

```
https://target/%3Cimg%20src=x%20onerror=alert(document.domain)%3E.rawcontent.html
```

Worked on the majority of AEM instances. Fails only when the dispatcher blocks requests for non-existent paths, or a custom 404 page replaces the default (AEM best practice).

### Reflected XSS — version 2 (`savedsearch` 400 page chain)

When a custom 404 blocks version 1, chain a second selector. `savedsearch` outputs a custom **400** error page that also reflects the path. AEM allows multiple selectors, so combine them:

```
https://target/%3Cimg%20src=x%20onerror=alert(document.domain)%3E.savedsearch.rawcontent.html
```

The 400 page is far less commonly customized than the 404, so this hits more instances. Fails only when unknown selectors are blocked or the 400 page is customized.

### Fix & residual primitive

Fix replaced the HTML serializer with `html5-serializer`. The `rawcontent` selector still functions today (still strips JS/CSS) but preserves sanitization. The strip-JS behaviour remains a useful **primitive**: if an HTML-injection sink is neutralised by page JavaScript (e.g. JS overrides an injected `form action`), `rawcontent` removes that JS and lets the injection stand — chain with a separate HTML-injection bug.

---

## CVE-2022-42351 — `listParagraphs` selector → internal-resource invocation

| | |
|---|---|
| Affected | AMS + CS |
| AMS fixed | 6.5.15 |
| CS fixed | 2022.10.0 |
| Bulletin | APSB22-59 |

### Servlet

```
@Component(service = Servlet.class)
@SlingServletResourceTypes(
    resourceTypes = "cq:Page",
    selectors     = "listParagraphs",
    extensions    = "html"
)
```

### Mechanism

`listParagraphs` accepts an **`itemResourceType`** query parameter controlling how listed nodes render. There was **no restriction** on which resourceType could be referenced. Normally a `sling:resourceType` cannot be invoked directly — it runs via a node that references it, and most internal nodes live under `/libs` (anonymous-unreadable). Because Sling resolution runs internally without ACL checks, `itemResourceType` lets an **unauthenticated** user invoke arbitrary internal AEM code. Thousands of internal resources become reachable — treat this as a gadget catalogue, not two URLs.

### Version disclosure (fingerprint at scale)

```
https://target/content/<page>.listParagraphs.html?itemResourceType=/libs/granite/ui/components/shell/help/about/about.jsp&limit=1
```

→ `About Adobe Experience Manager` + `Adobe Experience Manager 6.5.x`. Ideal nuclei fingerprint (see [fingerprinting-recon.md](fingerprinting-recon.md)).

### Information disclosure via querybuilder (SSRF to JCR search)

```
https://target/content/<page>.listParagraphs.html?itemResourceType=/bin/querybuilder.json&path=/content&limit=1
```

Reaches `/bin/querybuilder.json` even when that path is ACL/dispatcher-blocked — the JCR search engine for sensitive content, now callable by anonymous users. See [content-enumeration.md](content-enumeration.md).

### CVE-2022-42348 — reflected XSS via `path`

| | |
|---|---|
| AMS fixed | 6.5.15 |
| CS fixed | 2022.10.0 |
| Bulletin | APSB22-59 |

`/libs/cq/statistics/components/queries-by-result/html.jsp` outputs its `path` query parameter **without sanitization**. Reached via `listParagraphs`, query params pass through to the invoked resource:

```
https://target/content/<page>.listParagraphs.html?itemResourceType=/libs/cq/statistics/components/queries-by-result/html.jsp&path=%3Cimg%20src=x%20onerror=alert(document.domain)%3E&limit=1
```

This is one of thousands of invocable internal resources — enumerate others from a `/libs` resourceType wordlist ([wordlists/aem-internal-resourcetypes.txt](wordlists/aem-internal-resourcetypes.txt)) and from Green Jam's AEM CVE list. Many internal JSPs reflect a parameter or leak data.

> A bug found post-auth (e.g. as a content author) can often be re-reached unauthenticated once you have the `listParagraphs` gadget plus a query-string parameter — re-audit prior author-context findings.

---

## Validation & Severity

- **XSS confirm**: payload executes in the victim's browser context (`alert(document.domain)` proof, then a benign DOM-read PoC). Reflected variants need only a crafted URL; stored variants need the authoring step shown.
- **listParagraphs confirm**: response body is the rendered internal resource (version banner, querybuilder JSON, reflected `path`). Prove the resource is otherwise unreachable directly (ACL/dispatcher 403/404).
- **Severity**: reflected/stored XSS typically **P3–P2** (P2 when it hits authenticated/admin context or is broadly sprayable pre-auth). listParagraphs SSRF-to-querybuilder leaking sensitive content is **P2–P1** by data exposed. Always classify with the `vulnerability-rating` skill (Bugcrowd VRT).
- Record the target's flavour + version against the CVE fix table — a patched instance is a non-finding; an unpatched one is reportable to that tenant's program.
