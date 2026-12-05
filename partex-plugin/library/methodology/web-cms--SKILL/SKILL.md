---
name: web-cms-exploitation
description: >
  CMS-focused exploitation methodology for authorized web testing. Covers
  fingerprinting and enumeration of WordPress, Drupal, Joomla, Magento/Adobe
  Commerce; plugin/theme/module versioning; admin panels and approved default
  credential checks; known-CVE triage; wpscan/droopescan/CMSMap-style workflows;
  and cautious upload/theme/plugin abuse in labs. Triggers: CMS, WordPress,
  wp-admin, wpscan, Drupal, droopescan, Joomla, Magento, plugin, theme, module,
  extension, admin panel, default credentials, CVE.
version: 1.0.0
action_class: active_attack
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---
# Web CMS Exploitation

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

## Philosophy
CMS testing is ecosystem testing. Core may be patched while plugins, themes,
modules, admin workflows, old readmes, backup files, and upload handlers expose
real risk. Identify the platform, build an evidence-backed component inventory,
map it to known issues, then prove only the minimum impact authorized by scope.
Order of operations:
1. **Fingerprint** CMS family, base path, version, WAF/cache, admin surface.
2. **Inventory** core plus plugins/themes/modules/extensions with confidence.
3. **Triage** exact versions against CVEs and vendor advisories.
4. **Authenticate only if allowed** with provided creds or explicit low-rate
   default checks; never run blind credential attacks.
5. **Exploit cautiously**: safe probes first; RCE/upload proof only in approved
   labs; restore all changes.
6. **Evidence** every request, version source, role, scanner command, cleanup.
CMS findings often become critical through chains: exposed readme -> vulnerable
plugin -> upload bypass; LFI -> config secrets; editor role -> template edit ->
RCE. Prove each link and stop at the authorization boundary.
---
## Triggers / When to Use
Use when you see:
- WordPress: `/wp-login.php`, `/wp-admin/`, `/wp-content/`, `/wp-json/`,
  `/xmlrpc.php`, `wp-includes`, `wp-sitemap.xml`, WordPress generator.
- Drupal: `/user/login`, `/core/`, `/sites/default/`, `Drupal.settings`,
  `CHANGELOG.txt`, `/admin/modules`, `X-Generator: Drupal`.
- Joomla: `/administrator/`, Joomla generator, `/language/en-GB/`,
  `/administrator/manifests/files/joomla.xml`, `/api/index.php/v1/`.
- Magento / Adobe Commerce: `/customer/account/login`, `/admin`, `/static/`,
  `/media/`, `/pub/`, `Mage.Cookies`, `/graphql`, `/rest/V1/`.
- Generic: plugin/theme/module directories, public changelogs/readmes, package
  uploaders, media library, template editor, installer/updater, CMS nuclei hit.
Route adjacent cases: upload/LFI -> `web-file-inclusion-upload`; login/session ->
`web-auth-session`; REST/GraphQL -> `web-api-graphql`; admin XSS -> `web-xss`;
baseline mapping -> `web-methodology` / `recon-web-discovery`.
---
## Phase 0 — Scope and Evidence Setup
```bash
export TARGET='https://<TARGET>'
export OUT='cms-<target>-$(date +%Y%m%d-%H%M%S)'
mkdir -p "$OUT"/{raw,scans,screens,evidence}
printf '%s\n' "$TARGET" | tee "$OUT/target.txt"
curl -skI "$TARGET" | tee "$OUT/raw/headers.txt"
```
Record allowed hosts, accounts, rate limits, credential-test approval, and RCE
proof rules. If exploitation is not explicit, stay read-only.
---
## Phase 1 — Fingerprint CMS and Common Files
```bash
whatweb -a3 "$TARGET" -v | tee "$OUT/scans/whatweb.txt"
curl -skL "$TARGET" -o "$OUT/raw/home.html"
grep -Eio 'WordPress|Drupal|Joomla|Magento|Adobe Commerce|wp-content|wp-json|Mage\.|generator' \
  "$OUT/raw/home.html" | sort -u | tee "$OUT/scans/home-fingerprint.txt"
for p in /robots.txt /sitemap.xml /wp-sitemap.xml /readme.html /license.txt \
  /CHANGELOG.txt /README.txt /administrator/manifests/files/joomla.xml \
  /language/en-GB/en-GB.xml /composer.json /package.json; do
  curl -skL -m 8 -o "$OUT/raw/${p//\//_}" -w '%{http_code} %{size_download} '$p'\n' "$TARGET$p"
done | tee "$OUT/scans/common-files.txt"
```
Capture CMS family, base path/subdirectory, version evidence, public sensitive
files, cache/CDN/WAF behavior, and confidence level.
---
## Phase 2 — Admin Panels and Known CMS Paths
```bash
cat > "$OUT/cms-paths.txt" <<'EOF'
/wp-login.php
/wp-admin/
/wp-json/
/xmlrpc.php
/wp-content/plugins/
/wp-content/themes/
/user/login
/admin/modules
/core/CHANGELOG.txt
/sites/default/files/
/administrator/
/api/index.php/v1/config/application?public=true
/customer/account/login
/graphql
/rest/V1/products
/downloader/
EOF
while read -r p; do
  curl -sk -o /dev/null -w '%{http_code} %{size_download} %{redirect_url} '$p'\n' "$TARGET$p"
done < "$OUT/cms-paths.txt" | tee "$OUT/scans/cms-paths-status.txt"
```
An admin panel is not a finding by itself. Report it only when paired with
unauthorized access, sensitive disclosure, weak approved credentials, missing
MFA requirement, or exploitable component behavior.
---
## Phase 3 — WordPress Workflow
Key paths: uploads `/wp-content/uploads/YYYY/MM/`; plugins
`/wp-content/plugins/<slug>/`; themes `/wp-content/themes/<theme>/`; config
`wp-config.php` if disclosed; login `/wp-login.php` or `/wp-admin/`.
```bash
curl -skL "$TARGET" | tee "$OUT/raw/wp-home.html"
grep -Eo 'wp-content/(plugins|themes)/[^/"'"' ]+' "$OUT/raw/wp-home.html" \
  | sort -u | tee "$OUT/scans/wp-components.txt"
grep -Eo 'ver=[0-9][A-Za-z0-9._-]+' "$OUT/raw/wp-home.html" \
  | sort -u | tee "$OUT/scans/wp-asset-versions.txt"
curl -skL "$TARGET/readme.html" | tee "$OUT/raw/wp-readme.html"
curl -skL "$TARGET/wp-json/wp/v2/users" | tee "$OUT/raw/wp-json-users.json"
for i in 1 2 3 4 5; do curl -skI "$TARGET/?author=$i" | sed "s|$| author=$i|"; done \
  | tee "$OUT/scans/wp-authors.txt"
wpscan --url "$TARGET" --enumerate vp,vt,u --plugins-detection mixed \
  --random-user-agent --max-threads 5 --output "$OUT/scans/wpscan.txt"
```
Triage priorities: vulnerable plugins/themes, upload/file-read bugs, exposed
backups/config, REST/API auth bypasses, XML-RPC exposure, and admin/editor
capabilities. Verify `xmlrpc.php` with `system.listMethods` only; do not use
multicall brute force or pingback amplification without explicit authorization.
With approved admin creds in a lab, theme/plugin edit RCE proof must be a minimal
marker and immediately restored.
---
## Phase 4 — Drupal Workflow
Signals: `/user/login`, `/core/`, `/sites/default/`, `/sites/default/files/`,
`CHANGELOG.txt`, `/admin/modules`. Drupal 7-era PHP Filter could evaluate PHP;
Drupal 8+ does not install it by default.
```bash
curl -skL "$TARGET/CHANGELOG.txt" | tee "$OUT/raw/drupal-changelog.txt"
curl -skL "$TARGET/core/CHANGELOG.txt" | tee "$OUT/raw/drupal-core-changelog.txt"
curl -skL "$TARGET/user/login" | tee "$OUT/raw/drupal-login.html"
droopescan scan drupal --url "$TARGET" | tee "$OUT/scans/droopescan-drupal.txt"
nuclei -u "$TARGET" -tags drupal,cms -severity info,low,medium,high,critical \
  -o "$OUT/scans/nuclei-drupal.txt"
```
For Drupalgeddon-style CVEs, confirm exact version and patch level before any
exploit. With approved admin creds, avoid module install/config import unless
RCE proof is explicitly authorized. If PHP Filter is already enabled in a lab,
create a temporary marker page, capture it, then delete it.
---
## Phase 5 — Joomla Workflow
Signals: `/administrator/`, Joomla generator, XML manifests, `README.txt`, robots
paths. Joomla 4.0.0-4.2.7 is associated with CVE-2023-23752 unauthenticated API
information disclosure.
```bash
curl -skL "$TARGET" | grep -i 'generator.*joomla' | tee "$OUT/scans/joomla-generator.txt"
curl -skL "$TARGET/administrator/manifests/files/joomla.xml" | tee "$OUT/raw/joomla.xml"
curl -skL "$TARGET/language/en-GB/en-GB.xml" | tee "$OUT/raw/joomla-lang.xml"
curl -skL "$TARGET/administrator/" | tee "$OUT/raw/joomla-admin.html"
droopescan scan joomla --url "$TARGET" | tee "$OUT/scans/droopescan-joomla.txt"
# CVE-2023-23752 read-only probes; report only if sensitive data returns.
curl -skL "$TARGET/api/v1/users?public=true" | tee "$OUT/raw/joomla-api-users.json"
curl -skL "$TARGET/api/index.php/v1/config/application?public=true" \
  | tee "$OUT/raw/joomla-api-config.json"
```
With approved administrator access, template editing may execute PHP. Back up the
file, add a harmless marker, request once, restore, and verify marker removal.
---
## Phase 6 — Magento / Adobe Commerce Workflow
Lean on routes, static assets, headers, and APIs.
```bash
for p in /customer/account/login /admin /static/ /media/ /graphql /rest/V1/store/websites /pub/static/; do
  curl -sk -o /dev/null -w '%{http_code} %{size_download} '$p'\n' "$TARGET$p"
done | tee "$OUT/scans/magento-paths.txt"
curl -skL "$TARGET" | grep -Eio 'Magento|Adobe Commerce|Mage\.|static/version[0-9]+|/pub/static/|/media/' \
  | sort -u | tee "$OUT/scans/magento-fp.txt"
curl -sk "$TARGET/graphql" -H 'Content-Type: application/json' \
  --data '{"query":"{__typename}"}' | tee "$OUT/raw/magento-graphql-typename.json"
nuclei -u "$TARGET" -tags magento,cms -severity info,low,medium,high,critical \
  -o "$OUT/scans/nuclei-magento.txt"
```
Prioritize exposed admin/downloader, unpatched Adobe Commerce CVEs, `app/etc/env.php`
via LFI/source leak, GraphQL disclosure, unauthenticated API flaws, and provided
admin creds. Avoid payment/order mutation unless explicitly authorized.
---
## Phase 7 — Generic CVE and Component Triage
```bash
cat "$OUT"/scans/* 2>/dev/null | grep -Eio \
  '(wordpress|drupal|joomla|magento|plugin|theme|module|extension)[A-Za-z0-9_./?=&:-]*' \
  | sort -u | tee "$OUT/evidence/component-candidates.txt"
nuclei -u "$TARGET" -tags cves,cms,wordpress,wp-plugin,drupal,joomla,magento \
  -severity low,medium,high,critical -rate-limit 5 -o "$OUT/scans/nuclei-cms-cves.txt"
cat > "$OUT/evidence/cve-triage.md" <<'EOF'
| Component | Evidence | Version | CVE/advisory | Auth needed | Exploitability | Notes |
|---|---|---:|---|---|---|---|
EOF
```
Exact component + version beats scanner guesses. A directory path alone is low
confidence; confirm with manifests, readmes, asset versions, behavior, or UI.
Read exploit templates/scripts before use; prefer safe check-mode/manual probes.
---
## Concrete Default/Admin Credential Checks
Only if rules of engagement allow credential checks. Use provided creds first;
for lab defaults, keep attempts low-rate and auditable. Never run large wordlists,
credential stuffing, or password spraying from this skill.
```bash
printf 'Checked one approved credential pair against %s at %s: result=<fail/success>\n' \
  "$TARGET" "$(date -Is)" | tee -a "$OUT/evidence/credential-checks.txt"
```
If one credential works, stop further attempts and document role, reachable admin
functions, MFA state, and least-privilege impact.
---
## Exploitation Chains
- **Version leak -> vulnerable extension -> safe PoC:** read public metadata,
  confirm slug/version twice, map affected range, run non-destructive check, and
  capture request/response plus remediation.
- **Admin creds -> template/plugin edit -> RCE (authorized labs only):** log in
  with approved account; back up file; insert minimal marker or `id`/`whoami`;
  request once; save evidence; restore original; verify cleanup.
- **LFI/source leak -> CMS config secrets:** use `web-file-inclusion-upload`;
  target `wp-config.php`, Drupal `settings.php`, Joomla `configuration.php`, or
  Magento `app/etc/env.php` only when permitted. Redact secrets.
- **Media/package upload -> executable file:** upload harmless marker first,
  identify path and execution behavior, then do code-execution proof only if
  authorized and delete artifacts.
---
## OPSEC / Safety
- Stay within authorized hosts; beware XML-RPC pingback/SSRF causing third-party
  traffic.
- No blind brute force, password spraying, XML-RPC multicall abuse, or DDoS.
- Do not leave web shells, backdoored modules, new admins, modified templates,
  scheduled tasks, or config changes.
- Avoid destructive CMS actions: updates, theme switches, cache flushes, config
  imports, order/payment mutation, email/newsletter sends.
- Rate-limit scanners (`--max-threads`, `-rate-limit`) and prefer staging/lab for
  exploit proof. Redact secrets and follow engagement evidence policy.
---
## Pitfalls
- Cached assets and unused plugin directories cause false positives; validate
  active use where impact depends on activation.
- WordPress `?ver=` may be core version, plugin version, or build cache-buster;
  `/wp-json/wp/v2/users` exposes only users with public content.
- Hidden admin paths do not equal hardening; map sitemaps, links, REST endpoints,
  source maps, and redirects.
- Authenticated template RCE may be intended for admins; severity depends on role
  boundaries and whether lower roles can reach the editor.
- Public exploit scripts may be destructive or persistent; inspect before use.
---
## Deliverables / Evidence
For each finding include target URL; CMS and version confidence; component name,
slug/path, version and active/inactive state if known; exact proof request and
response; scanner command/output; CVE/advisory affected range; role required;
minimal exploit proof; cleanup verification; screenshots for UI changes; and
remediation (update/remove component, restrict admin, disable risky features,
harden uploads, block sensitive files, disable XML-RPC if unused, enforce MFA).
Evidence tree: `$OUT/raw/` HTTP bodies/headers; `$OUT/scans/` tool outputs;
`$OUT/screens/` screenshots; `$OUT/evidence/` notes, CVE triage, cleanup log.
---
## Related Skills
- `web-methodology` — baseline web fingerprinting and routing.
- `recon-web-discovery` — crawling, directory discovery, virtual hosts.
- `web-auth-session` — login, MFA, reset, sessions, credential policy.
- `web-file-inclusion-upload` — upload bypass, LFI/RFI, config/source leaks.
- `web-api-graphql` — WordPress REST, Magento GraphQL/REST, CMS APIs.
- `web-xss` — admin XSS chains when authorized.
- `web-access-control-idor` — CMS role and content access boundaries.
