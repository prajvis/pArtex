# AEM Fingerprinting & Recon

Confirm the target runs AEM, determine flavour (AMS vs CS) and version, and read the black-box red flags that predict a soft instance. Read [aem-architecture-overview.md](aem-architecture-overview.md) for the surfaces named here.

## Is it AEM?

Probe these (via `ccurl recon HEAD` / `ccurl web GET`):

| Indicator | Surface |
|---|---|
| Login page | `/libs/granite/core/content/login.html` (both author + publish) |
| CRXDE Lite | `/crx/de/index.jsp` |
| Package Manager | `/crx/packmgr/index.jsp` |
| Felix OSGi console | `/system/console` (often dispatcher-blocked) |
| Clientlib proxy | `/etc.clientlibs/...` (modern) or `/etc/clientlibs/...` (legacy) in page source |
| Asset paths | `/content/dam/...` image references |
| DefaultGETServlet | `/content.1.json` returns JSON node listing |
| Headers | Day-Communique / Sling hints; AEM error page styling |

## Version

The `listParagraphs` about-component gadget (CVE-2022-42351) returns the version banner on unpatched instances:

```
https://target/content/<published-page>.listParagraphs.html?itemResourceType=/libs/granite/ui/components/shell/help/about/about.jsp&limit=1
```

→

```
About Adobe Experience Manager
Adobe Experience Manager 6.5.13
Copyright © 1993 - 2019 Adobe and its licensors. All rights reserved.
```

Map the version against the [CVE fix table](sling-selector-attacks.md) to know which selector bugs remain live. On a patched instance this gadget is closed — fall back to error-page strings, clientlib hashes, or known-path probing.

### Nuclei at scale

The about-component request makes a clean nuclei fingerprint: match `Adobe Experience Manager` + extract the version regex. Run across a host list to map AEM exposure and version distribution. Only fire against in-scope or sanctioned hosts.

## Flavour: AMS vs Cloud Service

| Signal | Leans |
|---|---|
| Patches lag, older 6.5.x version | **AMS** (on-prem / Adobe-managed) — spray target for known core CVEs |
| Always-current version, fast CVE closure | **Cloud Service** — core CVEs short-lived |
| Admin cannot write executable paths | **Cloud Service** behaviour |

Submit core-product bugs against AMS and CS as independent targets (separate codebases).

## Black-box red flags

Signals that an AEM instance is mis-architected and likely soft:

- **Auth journey served by AEM** — financial institutions running their logged-in authenticated journey on an AEM box on `www`. AEM as a CMS hosting auth is poor practice → richer attack surface.
- **Legacy clientlib paths** (`/etc/clientlibs/...` instead of proxied `/etc.clientlibs/...`) — implies `/etc` opened for read to serve JS, which over-exposes `/etc` (including `/etc/packages`). Adobe introduced the `etc.clientlibs` proxy specifically to avoid opening `/etc`.
- **Reflective `resourceType` / `path` parameters** in observed requests — point them at internal resources.
- **DefaultGETServlet reachable** on `/content` (`.json` listings succeed) — dispatcher not blocking property dumps.
- **`/bin/querybuilder.json` directly reachable** — dev tool exposed to anonymous.
- **CRXDE / Package Manager / Felix console reachable** unauthenticated or behind weak basic-auth.

## Recon → exploitation handoff

1. Confirm AEM + grab version → know the live CVE set.
2. Determine flavour → prioritise (AMS = spray known CVEs; CS = focus on customer implementation + fresh bugs).
3. Note which security surfaces are exposed (querybuilder, CRX, DefaultGETServlet) and which selectors the dispatcher blocks.
4. Hand to [sling-selector-attacks.md](sling-selector-attacks.md) / [dispatcher-bypass.md](dispatcher-bypass.md) / [content-enumeration.md](content-enumeration.md).
