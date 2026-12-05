# AEM Write-Path RCE

When write access exists — author/low-priv content creation, or broken ACLs on executable paths — AEM offers paths from content-write to remote code execution. These require a write primitive (authoring, mis-set ACL, or a chained vuln); black-box anonymous testing usually stops at enumeration/XSS. Read [aem-architecture-overview.md](aem-architecture-overview.md) for the resolution + folder model.

## Arbitrary `sling:resourceType` node → JSP shell

Sling resolves a content node's `sling:resourceType` to a rendering script in `/apps` (then `/libs`), running it **server-side without an ACL read check**. If you can:

1. Write a content node with an **arbitrary** `sling:resourceType`, **and**
2. Write a JSP (shell) to `/apps` or `/libs` that the resourceType resolves to,

then requesting the content node executes the JSP → RCE. JSP files render (not download) when hit through Sling, so a planted `.jsp` containing a web shell runs.

```
# 1. content node points at attacker script
/content/<writable>/jcr:content   sling:resourceType = "apps/evil/shell"

# 2. /apps/evil/shell/shell.jsp  contains JSP scriptlet executing commands

# 3. request the content node → JSP executes
https://target/content/<writable>.html
```

Constraint: the resolved script must live in `/apps` or `/libs`. Pointing at arbitrary filesystem paths does not work — Sling only resolves within the repo's script search paths. So RCE needs write to **both** a content node (arbitrary resourceType) **and** an `/apps`/`/libs` script location (broken ACLs).

### Vulnerable-component variant (no script write needed)

If you cannot write to `/apps`/`/libs` but can create content nodes, point `sling:resourceType` at an **existing** vulnerable core component (see [aem-xss-gadgets.md](aem-xss-gadgets.md)) and set the vulnerable property → author→admin XSS rather than RCE. Lower bar, still impactful.

## `crx-quickstart/install` ZIP auto-install

AEM auto-installs any package ZIP dropped into `<install>/crx-quickstart/install` on the next restart — same format as Package Manager / CI-CD deploys. An arbitrary file-write primitive into that directory plus a restart → your package (with a JSP shell or OSGi bundle) installs → RCE.

```
# write a valid content package ZIP here:
<install>/crx-quickstart/install/evil-package.zip
# → installed automatically on next AEM restart
```

Exact path is `crx-quickstart/install`. Chains with any LFI-to-write / arbitrary-file-write bug on the host.

## Package Manager / CRX (`/crx/packmgr/`)

If CRX Package Manager is reachable with upload rights (weak/default creds, exposed to anonymous, or a session you obtained), upload + install a malicious package → RCE. This is the supported deployment path, so an authorized session has full code-deploy capability. Treat any unauthenticated/weak-auth Package Manager exposure as critical.

## Replication-agent credential abuse

The author stores credentials to push content to publish instances (replication agents). Author-side compromise → those credentials → control of what reaches publish, or repointing the AEM instance. Recovering replication-agent config/creds (e.g. via `/etc` exposure or querybuilder) extends author compromise to the publish tier.

## Validation & Severity

- **Confirm RCE** carefully and within ROE: prove execution with a benign, non-destructive command (e.g. `id` / hostname echo into a unique marker), never destructive payloads. Capture the exact write + trigger requests.
- **Do not** install persistent backdoors, exfiltrate beyond proof, or disrupt the instance.
- **Severity**: RCE → **P1**. Author→admin XSS via resourceType → **P2–P1**. Unauthenticated Package Manager / `crx-quickstart/install` write → **P1**. Classify with `vulnerability-rating`.
- RCE on shared Cloud Service tenancy has wider blast radius — note tenancy model in the report; AMS RCE is per-tenant.
