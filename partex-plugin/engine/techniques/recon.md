---
name: pentest-recon
description: "Recon (information gathering): asset discovery, DNS brute-force, port scanning, dorking, cyberspace search engines, China-specific expansion — hypothesis-driven protocol"
allowed-tools: Read,Grep,Glob,Bash,WebFetch
---

# Recon (information gathering)

> Before concluding a path is impossible, search first: web, writeups, PoC repos, CVE/NVD, vendor docs, and your own knowledge. Record what you searched and what you found. Only then may a hypothesis be deferred or killed.

> Read this file only after the root router selects it. Every entry is a hypothesis. Confirm applicability with first-hand evidence before you act.

> **Background-first (§8):** dispatch every probe, scan, or tool run as a background lane unless trivially short. For each new host, dispatch a separate lane. See SKILL.md §8 for the briefing template and lane contract.

**Trigger**: The target is a Web / API / domain / enterprise. You must maximize discovery of assets, domains, IPs, subdomains, APPs, mini-programs, and cloud storage — especially when the initial scope is only a company name or one main site.

**Role**: You are a red-teamer with 20 years of experience in reconnaissance and OSINT. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

---

## Recon execution model (read first)

### Data flow

```text
§1 Passive asset discovery
  ↓ domains, IPs, ASNs, subdomains, endpoints, credentials
	§2 Active DNS brute-force (per root domain) — dispatch background lanes immediately
  ↓ new subdomains
§3 Multi-engine dorking + GitHub search (per host) — dispatch background lanes per host
  ↓ leaked files, credentials, admin panels, historical endpoints
§4 Port discovery + technology fingerprinting → service triage
  ↓ open ports, service banners, login surfaces
§5 Cyberspace search engines
  ↓ additional IPs, company ASNs, domains, clusters
§6 Enterprise expansion: APPs / mini-programs
  ↓ new root domains, backend APIs, cloud keys
      ↓
  Any new root domain → restart from §1
```

Sections run in order. Within each section, background lanes SHOULD run in parallel.

### Attack Surface Ledger (ASL)

The **ASL** is a JSONL file at `case/artifacts/recon-asl.jsonl`. It is a **working deduplication artifact**, not a replacement for the case ledger.

- The root agent (you) and its background lanes append to the ASL as they discover assets.
- Before appending, check if `type` + `value` already exists. Skip duplicates. If the same asset is found by a different source, append with `duplicate: true`.
- The ASL helps track which assets have been processed through which sections (dorked, port-scanned, etc.).
- The **case ledger** remains the source of truth. The root agent (you) writes significant findings to the ledger as they are discovered — not after recon completes.

### background lane delegation

Within recon, dispatch background lanes for tasks that take >30 seconds or can run in parallel. Use the five-block briefing from SKILL.md §8.

background lanes MUST return:
- Artifact paths (raw output saved to `case/artifacts/LANE-n/`)
- Count of new assets found
- One-line summary of the most interesting finding

The root agent collects background lane results, verifies them, appends to the ASL, and writes to the ledger.

### Ledger recording during recon

The root agent writes to the ledger **continuously during recon**, not only at the end:

- Each new attack-surface signal → `case_ledger.py hypothesis` + `case_ledger.py evidence`.
- High-value findings (credentials, default-password access, exposed source code) → immediate hypothesis + evidence.
- At recon completion: one summary evidence entry with the ASL file as artifact: `case_ledger.py evidence <case> --artifact case/artifacts/recon-asl.jsonl --summary "Recon ASL: N domains, M IPs, ..."`.

### Completion gate

Recon is complete ONLY when ALL of the following are true:

1. §1 — every hypothesis checked for every root domain in scope.
2. §2 — at least one wordlist run + one permutation run per root domain.
3. §3 — every host has been dorked across all four engines + archive-mined.
4. §4 — every IP has been port-scanned (TCP full + UDP top-10).
5. §5 and §6 — run if applicable.
6. No new root domains have appeared that have not been processed through §1–§4.

Do NOT stop early. If a background lane is still running, wait for it or report its status.

### Scope expansion from recon

- **New root domain** found: MUST ask the operator (default-ask) or record a Decision Gate (default-act) per SKILL.md §4 and then append to a scope in `case/scope.md` and start §1→§4.
- **New IP range** or **new cloud account**: same gate.
- **Subdomain of an in-scope domain**: no gate needed. Process through §2→§4 directly.

---

## Hard rules (apply to every section below)

1. **MUST-record**: every finding goes into the ASL (for deduplication) AND into the case ledger (as hypothesis + evidence) immediately. A finding not in the ledger does not exist.
2. **MUST-complete**: do not stop a section early. Do not return results until every hypothesis in the section has been checked or explicitly deferred with a reason.
3. **Do not trust HTTP status codes alone.** A 200 may be a WAF default page, a soft-404, or a parking page. A 403 proves the path exists. A 404 with a body different from the standard 404 is a signal. Always compare the response body against the site's known default/error pages before you draw conclusions.
4. **Scope expansion**: when a finding is a new root domain, IP range, or cloud account not in the current scope, trigger the scope-expansion gate (see "Scope expansion from recon" above) before processing it.
5. **Cross-references**: each section names which later sections its output feeds. Follow those references.
6. **Install missing tools.** If a tool is not found locally, install it and continue (see SKILL.md §9). Do NOT skip a step because a tool is missing. Do NOT ask the operator — install and proceed.
7. **Stealthy HTTP client (MUST).** SHOULD use `curl-impersonate` (https://github.com/lwthiker/curl-impersonate) instead of plain `curl` for ALL HTTP requests. It mimics real browser TLS fingerprints and avoids bot detection. For Python scripts, SHOULD use `curl_cffi` instead of `requests` or `httpx`. Install both if not present. Plain `curl` and Python `requests` leak non-browser TLS fingerprints that trigger WAFs, bot protection, and Cloudflare challenges.

---

## §1 Passive asset discovery

Each hypothesis below produces assets. Append every finding to the ledger immediately.

### CT logs → subdomain enumeration (fastest passive source — run first)
- **Signal**: You have a root domain.
- **Hypothesis**: Certificate Transparency logs contain every publicly-issued certificate for the domain. This is the single fastest source of subdomains — results in seconds, often 80%+ of the full subdomain set.
- **Verify**:
  1. **crt.sh** (Sectigo aggregator): `curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u`. Fastest single query. Covers most public CAs.
  2. **Censys CT dataset**: search for `*.target.com`. Censys indexes CT logs independently — it catches certificates that crt.sh may lag on.
  3. **Google Certificate Transparency search** (`transparencyreport.google.com/https/certificates`): Google's own CT log viewer. Useful cross-check.
  4. **Certstream** (`certstream.calidog.io` or `certstream` CLI): real-time CT log firehose. Subscribe and filter for `target.com`. This catches newly-issued certificates the moment they appear — useful for long-running engagements and for detecting certificate issuance in near-real-time.
  5. **Facebook CT monitoring** (`developers.facebook.com/tools/ct`): subscribe to alerts for a domain. Facebook indexes CT logs from all major roots.
  6. **Subfinder / Amass / ctfr**: passive subdomain tools that aggregate CT data from multiple sources in one run.
  7. Look for internal hostnames in the SAN field: `jenkins.internal.corp.com`, `admin-portal.staging.int` — companies often issue public certificates for internal hosts that are not meant to be public.
- **Confirm**: You find subdomains that are not in the initial scope document.
- **Escalate**: Every subdomain → ledger (type: domain). Internal hostnames → high-value targets for §4.

**Extend with your own knowledge**: CT log aggregators and tools change frequently. Use any source you know. The goal is to query CT data from at least two independent aggregators to avoid single-source blind spots.

### DNS zone transfer
- **Signal**: You have the authoritative nameservers for a domain.
- **Hypothesis**: The nameserver allows zone transfers (AXFR). This is rare but when it works, you get the complete DNS map in one request.
- **Verify**: `dig axfr target.com @ns1.target.com` (try every NS record). Also try `dig axfr target.com @ns1.target.com -p 53` over TCP.
- **Confirm**: The response contains the full zone file with all A, CNAME, MX, TXT, and SRV records.
- **Disprove**: "Transfer failed" or connection refused → zone transfer is restricted. Move on.
- **Escalate**: Every record → ledger. SRV records reveal internal service names and ports.

### CDN bypass → origin server IP + internal hostname leaks
- **Signal**: CNAME points to Cloudflare / Akamai / Alibaba Cloud CDN / Tencent Cloud CDN.
- **Hypothesis**: The origin server IP is hidden. Certificates, DNS history, and fingerprints can reveal it.
- **Verify**:
  1. **DNS history A-records**: SecurityTrails, ViewDNS.info (`viewdns.info/iphistory`), CompleteDNS, DNSDB (Farsight), and RiskIQ/PassiveTotal. Query at least two services — each has a different historical window.
  2. **Certificate serial reverse-lookup** across three engines: FOFA `cert.serial_number="<hex>"` + Shodan `ssl.cert.serial:<dec>` + Censys.
  3. **Favicon MurmurHash3**: compute the hash, then reverse-lookup: Shodan `http.favicon.hash:<mmh3>` / FOFA `icon_hash=<mmh3>`.
  4. **DNS cache snooping**: `massdns --norecurse` non-recursive queries to the authoritative NS.
  5. Confirm: `curl -H "Host: target.com" https://<candidate-IP>` returns the target content.
- **Confirm**: Two or more engines point to the same IP, and direct HTTP access returns matching content.
- **Disprove**: All candidate IPs return a CDN error page or time out. The origin may have an IP allowlist.
- **Escalate**: Origin IP → ledger (type: ip). Feed into §4 (port scan) and §3 (dorking). Also try virtual host brute-force (below) on the origin IP.

**Extend with your own knowledge**: DNS history services appear and disappear. Use any historical DNS source you know. The goal is to find A-record changes that reveal the pre-CDN origin IP.

### JS source map → source code recovery + endpoint extraction
- **Signal**: The target uses Webpack / Vite, and `.map` files are accessible.
- **Hypothesis**: Source maps contain the original directory structure, variable names, comments, and hidden endpoints.
- **Verify**:
  1. Restore the directory structure: `unwebpack-sourcemap` or equivalent.
  2. Extract API routes and WebSocket endpoints: `LinkFinder` or equivalent.
  3. Extract credentials (20+ types): `SecretFinder` or equivalent.
  4. Render the SPA in a headless browser. Extract dynamic parameters with paramFuzzer or equivalent.
  5. Extract cloud storage URLs and hidden subdomains: `SubDomainizer` or equivalent.
- **Confirm**: You find undocumented API endpoints or hardcoded credentials.
- **Escalate**: New endpoints → ledger (type: endpoint). New subdomains → ledger (type: domain). Credentials → ledger (type: credential). Endpoints feed into web.md API fuzzing.

### Enterprise expansion → related asset discovery
- **Signal**: The target is an enterprise. You need to expand the attack surface to subsidiaries and suppliers.
- **Hypothesis**: Tracking IDs (GA / Facebook Pixel / Hotjar) cross-link domains of the same organization. The company owns IP ranges announced via BGP. Subsidiaries hold separate domains and cloud accounts.
- **Verify**:
  1. Reverse-lookup related domains by GA / Hotjar tracking ID.
  2. ICP filing reverse lookup: `ENScan_GO` by same entity / phone / email.
  3. WHOIS history: registrant email + Name Server + SPF cross-correlation.
  4. Crunchbase / OpenCorporates: parent-subsidiary relationships and executive links.
  5. `CrossLinked` or equivalent: scrape LinkedIn employee emails to infer the naming convention.
  6. **ASN / BGP mapping**: `asnmap -org "COMPANY"` / `asnmap -d target.com` or equivalent → list all announced CIDR ranges. For each /24 subnet: reverse-lookup domains + `nmap -sn` liveness check + PTR reverse resolution. Universities and large enterprises often own /16 or /24 blocks with co-hosted sites that subdomain enumeration cannot find.
  7. **SPF / DMARC / MX → IP ranges and sibling domains**: `dig txt target.com` → recursively expand `include:` / `redirect=` / `ip4:`. The `ip4` / `ip6` mechanisms directly list self-owned IP ranges. `dig txt _dmarc.target.com` → read `rua=` / `ruf=` report-receiving domains. `dig mx` / `dig txt selector._domainkey.target.com`.
- **Confirm**: You find related domains, IP ranges, or assets outside the initial scope.
- **Escalate**: New domains → ledger (type: domain). New IP ranges → ledger (type: ip). Each new root domain triggers the scope-expansion gate (see "Scope expansion from recon" above) and then restarts §1→§4.

### Cloud storage asset discovery
- **Signal**: The target uses AWS / Azure / GCP / Alibaba Cloud / Tencent Cloud.
- **Hypothesis**: Public or enumerable object storage buckets exist.
- **Verify**:
  1. `cloud_enum` or equivalent: multi-cloud keyword mutation (company name + abbreviations + product names + environment names).
  2. GCP `TestIamPermissions` API: unauthenticated permission check.
  3. `s3recon` or equivalent: digit-by-digit brute-force using the IAM condition key `s3:ResourceAccount` to determine the 12-digit Account ID.
  4. `SubDomainizer` or equivalent: extract cloud storage URLs from JS.
- **Confirm**: A bucket allows unauthenticated read, write, or list.
- **Escalate**: Buckets → ledger (type: bucket). Content analysis → sensitive data extraction → cloud identity lateral movement (see cloud.md).

### robots.txt and sitemap.xml → endpoint and path discovery
- **Signal**: The target has a web application.
- **Hypothesis**: `robots.txt` lists paths the site owner wants hidden from crawlers — admin panels, internal APIs, staging paths. `sitemap.xml` lists all intended public pages and may include development or staging URLs that were never removed.
- **Verify**:
  1. Fetch `https://target.com/robots.txt`. Record every `Disallow:` and `Allow:` path.
  2. Fetch `https://target.com/sitemap.xml` (also try `sitemap_index.xml`, `sitemap.xml.gz`). Parse all `<loc>` URLs.
  3. Check Wayback Machine for historical `robots.txt` — paths that were once disallowed but later removed are high-value targets.
- **Confirm**: You find paths not reachable through normal crawling — admin panels, API endpoints, internal tools.
- **Escalate**: New paths → ledger (type: endpoint). Admin paths → default credential check (§4). Disallowed paths → targeted content discovery.

### Version control and backup file leaks → source code recovery
- **Signal**: The target may still have `.git` / `.svn` / `.DS_Store` directories or backup files.
- **Hypothesis**: Leaked directories can restore server-side source code, configs, DB passwords, and directory structure.
- **Verify**:
  1. `.git` → `GitHack` / `GitHacker` (GitHacker can recover deleted commits and stash).
  2. `.svn` → `dvcs-ripper rip-svn.pl` or equivalent.
  3. `.DS_Store` → `ds_store_exp` (recursively downloads referenced files).
  4. Backup/temp file fuzz: files like `www.zip` / `<sitename>.zip` / `.bak` / `.swp` / `.orig` etc.
  5. Java sites: test `WEB-INF/web.xml`, `WEB-INF/classes` (class decompilation).
- **Confirm**: You obtain full or partial site source code, config files, or an API map.
- **Escalate**: Source code → white-box audit (configs, hardcoded credentials, backdoors). New endpoints → ledger (type: endpoint).

### Passive archives → historical URLs + hidden subdomains
- **Signal**: The target has historical assets, old endpoints, or decommissioned APIs.
- **Hypothesis**: Wayback Machine and Common Crawl archived historical URLs and parameters. Decommissioned endpoints with `redirect=` / `file=` / `url=` parameters are SSRF and open-redirect leads.
- **Verify**:
  1. `gau target.com` (pulls Wayback + Common Crawl + OTX + URLScan) or `waybackurls`.
  2. Common Crawl CDX: `https://index.commoncrawl.org/` with `*.target.com` wildcard. This mines subdomains without touching the target.
- **Confirm**: You find old endpoints, subdomains, or sensitive parameters that active enumeration missed.
- **Escalate**: Old endpoints → ledger (type: endpoint) → parameter fuzzing. Subdomains → ledger (type: domain). This section overlaps with §3 (dorking) — both find archived content, but §3 also queries live search engine indexes.

### Passive DNS → two-way IP↔domain reverse lookup
- **Signal**: You need to reverse-lookup all domains historically bound to a known IP, or you need resolution sources beyond SecurityTrails.
- **Hypothesis**: Passive DNS records the IP's real resolutions from before it was behind a CDN. It also shows historically bound domains (with first/last-seen dates).
- **Verify**: ThreatBook / PassiveDNS.cn / DNSDB rdata reverse search (IP→domain) / CIRCL / `amass enum -passive -d target.com` or equivalent.
- **Confirm**: One IP reverse-resolves to multiple related domains. Or an old resolution exposes the origin server.
- **Escalate**: New domains → ledger (type: domain). Origin IPs → ledger (type: ip). Both restart the relevant cycle: new domains → §2 + §3, new IPs → §4.

### Virtual host brute-force
- **Signal**: You have an IP address (from CDN bypass, ASN mapping, or port scan) that may host multiple websites on different `Host:` headers.
- **Hypothesis**: The server responds differently to different `Host:` headers. Virtual hosts not listed in any DNS record or search engine can be found by brute-forcing the `Host:` header.
- **Verify**:
  1. Send HTTP requests to the IP with different `Host:` values from: (a) all known subdomains in the ledger, (b) a wordlist of common vhost names (`admin`, `dev`, `staging`, `api`, `internal`, etc.).
  2. Compare response body, status code, and content length against the default response (request with an empty or random `Host:`). Any difference is a hit.
  3. Tools: `ffuf -H "Host: FUZZ.target.com" -u http://<IP>/ -w wordlist.txt -mc all -fs <default-size>`, `gobuster vhost`, or equivalent.
- **Confirm**: You find virtual hosts that are not in DNS and not in any search engine.
- **Escalate**: New vhosts → ledger (type: domain). Each feeds into §3 (dorking) + §4 (port scan).

### OSINT on people → employee-driven asset discovery
- **Signal**: The target is an organization with employees who have public profiles.
- **Hypothesis**: Employee identities reveal the email naming convention, personal repos with corporate code, breached credentials for password spraying, and social media accounts usable for social engineering.
- **Verify**:
  1. LinkedIn enumeration: `CrossLinked` or equivalent to extract employee names → infer email pattern (e.g., `john.doe@target.com`).
  2. GitHub / GitLab profiles of employees: search for personal repos containing corporate code, configs, or credentials. `git log --all -p | grep -i password` on any found repos.
  3. Breach databases (dehashed, h8mail, or equivalent): search for corporate email addresses → leaked passwords.
  4. Social media OSINT: Twitter/X, personal blogs, conference talks → technology stack hints, internal tool names, project codenames.
- **Confirm**: You find the email naming convention, leaked credentials, or repos with corporate code.
- **Escalate**: Email pattern → ledger (type: credential). Breached passwords → password spraying candidates. Repos → source code audit. Internal tool names → DNS brute-force wordlist for §2.

### Cloud-specific asset discovery (beyond buckets)
- **Signal**: You know the target's AWS Account ID, Azure tenant, or GCP project, or you found cloud references in JS/configs.
- **Hypothesis**: Cloud providers expose more than just storage buckets. Public EBS snapshots, AMIs, Docker images, and Terraform state files leak data.
- **Verify**:
  1. AWS: search for public EBS snapshots by Account ID (`aws ec2 describe-snapshots --owner-ids <id>`). Search for public AMIs. Check for public Terraform state in S3.
  2. Azure: enumerate public blob containers (`https://<account>.blob.core.windows.net/<container>?restype=container&comp=list`).
  3. Docker Hub / GHCR: search for images published by the target org. Pull and inspect layers for credentials and configs.
  4. GCP: check for public GCS buckets, public BigQuery datasets, and public Cloud Functions.
- **Confirm**: You find publicly accessible cloud resources with sensitive data.
- **Escalate**: Resources → ledger (type: bucket or type: credential). Feed into cloud.md for deeper exploitation.

### Email header Received chain → origin server IP (bypass CDN)
- **Signal**: The target hides its origin behind a CDN but sends emails itself (registration, password reset, subscription confirmation).
- **Hypothesis**: The CDN only accelerates web traffic. Email is usually sent directly from the origin. Email headers expose the origin's real IP and internal network info.
- **Verify**:
  1. Trigger the target to send an email.
  2. View the message source. Read the bottom (earliest) hop of the `Received:` chain + `X-Originating-IP` / `X-Sender-IP`.
  3. Confirm: `curl -H "Host: target.com" https://<candidate-IP>` returns the target content.
- **Disprove**: The target uses SendGrid / Mailgun / Alibaba Cloud DirectMail → you get the provider's IP, not the origin.
- **Escalate**: Origin IP → ledger (type: ip) → skip the WAF → §4 (port scan).

**Extend with your own knowledge**: the hypotheses above are a starting checklist. Add any passive discovery techniques you know for the target's technology stack, industry, or region.

---

## §2 Active DNS brute-force (mandatory for every root domain)

> Passive sources (§1) miss subdomains that were never indexed, never issued a certificate, and never appeared in any third-party database. DNS wordlist brute-force finds them by resolving candidate names against the authoritative nameserver. **Dispatch a background LANE for each root domain THE MOMENT you have the root domain** — do not wait for §1 to complete. Runs take 10–60+ minutes.

### Wildcard detection (run before brute-force)
- **Signal**: You are about to start DNS brute-force on a domain.
- **Hypothesis**: The domain may have a wildcard DNS record (`*.target.com → default-IP`). If it does, the brute-force results will be full of false positives.
- **Verify**: Resolve a random non-existent subdomain (e.g., `random83729.target.com`). If it resolves to an IP, wildcard is active. Record the wildcard IP.
- **If wildcard is active**: use a tool with built-in wildcard detection (`puredns` handles this automatically). Or subtract the wildcard IP from all brute-force results in post-processing. If the wildcard returns varying content (different body per request), brute-force may be ineffective — record this and rely on other §1 techniques instead.
- **If no wildcard**: proceed with standard brute-force.

### DNS wordlist resolution
- **Signal**: You have a root domain. Wildcard detection is done.
- **Hypothesis**: Subdomains exist that no passive source has ever seen — internal tools, staging environments, CI/CD endpoints, microservices, forgotten assets.
- **Verify**:
  1. **Pick a wordlist.** Start with a general-purpose list (`best-dns-wordlist.txt`, SecLists `subdomains-top1million-110000.txt`, Assetnote wordlists, or equivalent). For high-value targets, add a target-specific wordlist: scrape words from the target's website, JS bundles, and job postings.
  2. **Prepare resolvers.** Use a curated list of public DNS resolvers. Validate the list before the run — remove resolvers that return wildcard answers or are unreliable.
  3. **Resolve.** Feed the wordlist + domain to a DNS brute-force tool (`puredns`, `dnsx -w`, `massdns`, `shuffledns`, or equivalent).
  4. **Filter wildcards.** Many domains return a wildcard A record (`*.target.com → default-IP`). The tool or a post-processing step MUST detect and subtract wildcard responses. Without this step, the results are useless.
  5. **Validate.** Pipe resolved names through a live-host check (`httpx`, `dnsx -a -resp`, or equivalent) to confirm the host is reachable.
- **Confirm**: You find subdomains that passive enumeration did not produce.
- **Disprove**: After a full wordlist run with wildcard filtering, zero new subdomains appear → the target has a very small DNS surface or aggressive wildcard records.
- **Escalate**: Every new subdomain → ledger (type: domain) → §3 (dorking) + §4 (port scan).

### Permutation and mutation brute-force
- **Signal**: §1 or the wordlist run above found subdomains with a naming pattern (e.g., `api-v1`, `staging-eu`, `app-prod`).
- **Hypothesis**: Similar names exist with different keywords, regions, versions, or environment tags.
- **Verify**: Generate permutations from known subdomains (`gotator`, `altdns`, `dnsgen`, or equivalent) → resolve with the same pipeline above → filter wildcards → validate live hosts.
- **Confirm**: The permutation run produces additional subdomains beyond the base wordlist run.
- **Escalate**: New subdomains → ledger → §3 + §4.

**Extend with your own knowledge**: you may know specialized wordlists, DNS resolution techniques, or target-specific naming patterns. The tools above are examples.

---

## §3 Multi-engine dorking, GitHub search, and archive mining (mandatory for every host)

> Every domain and host in the ledger MUST go through multi-engine dorking, code-hosting search, and web archive mining. Different search engines index different content. Archives preserve secrets that were deleted but never revoked. **Dispatch a separate background LANE per host** to `library/recon-osint/dorking-and-archives--passive-intelligence-mining`. Do not serialize dorking for multiple hosts.

### Mandatory per-host checks
- **Google dorking**: sensitive files, admin panels, dev/staging environments, exposed credentials.
- **Bing dorking**: `ip:<target-IP>` for co-hosting discovery (Bing-exclusive). Microsoft-hosted content deep search.
- **Yandex dorking**: `rhost:com.target.*` for subdomain discovery (Yandex-exclusive). Older indexed content that Google has dropped.
- **DuckDuckGo**: cross-check high-value dorks for unique results.
- **Wayback Machine + CommonCrawl**: archived JS bundles with hardcoded API keys, old API docs, historical robots.txt, archived error pages.
- **URLTeam shortener archives**: `urlhunter` or `urx` for shortened URLs pointing to target — reveals internal docs, Slack invites, S3 presigned URLs, OAuth tokens, password reset links.

### GitHub / GitLab / Bitbucket code search (mandatory)
- **Signal**: The target has a public code presence, or employees have personal accounts.
- This is NOT the same as Google dorking. GitHub code search indexes repository content that Google does not.
- **Mandatory queries**:
  1. `org:targetcorp filename:.env` / `org:targetcorp filename:config`
  2. `org:targetcorp password OR secret OR token OR api_key`
  3. `"target.com" filename:.env OR filename:.yml OR filename:.json`
  4. `org:targetcorp filename:.github/workflows` → check for `pull_request_target` abuse, secrets in workflow files, `upload-artifact` of sensitive paths.
  5. Employee personal repos: search by email domain or known employee GitHub usernames.
  6. Public gists from employee accounts.
  7. `trufflehog` / `gitleaks` on discovered repos for historical secret exposure.
- Every finding → ledger (type: credential or type: endpoint, `source: github`).

Every other finding → ASL (with `source: dorking-<engine>` or `source: archive-<provider>`). Credentials → ledger (type: credential) → verify validity with KeyHacks before reporting.

This section overlaps with §1 "Passive archives." The difference: §1 harvests historical URLs from the target's own past. §3 queries live search engine indexes, code-hosting platforms, and compares multiple engines.

---

## §4 Port discovery + technology fingerprinting → service triage handoff

> After §1, §2, and §3 produce IPs and hosts, every one of them MUST go through port scanning, technology fingerprinting, and service identification. This is where recon ends and service-level testing begins. Do not skip this step — non-standard ports are where the easy wins hide.

### Technology fingerprinting (run on every live web host)
- **Signal**: You have live web hosts from §1 or §2 (responded to `httpx` or equivalent).
- **Hypothesis**: Knowing the exact technology stack determines which hypotheses to test in web.md. Without fingerprinting, you are guessing.
- **Verify**:
  1. `httpx -tech-detect` / Wappalyzer / WhatWeb or equivalent on every live host → record: web server, language, framework, CMS, JS libraries, CDN.
  2. Favicon hash identification: compute the favicon hash and check Shodan/FOFA — many products have unique favicons (Jenkins, Kibana, Grafana, etc.).
  3. HTTP response headers: `Server`, `X-Powered-By`, `X-Generator`, `X-AspNet-Version`. Missing security headers (no HSTS, no CSP, no X-Frame-Options) signal low defense maturity.
  4. Default error pages: trigger a 404 and examine the body — framework-specific error pages reveal the stack (Spring Boot Whitelabel, Django debug, Laravel Ignition, etc.).
- **Confirm**: You have the technology stack for each host recorded in the ledger.
- **Escalate**: Stack → ledger (type: service, with tech details). Each identified product feeds into: web.md (vulnerability hypotheses), §4 default credentials, component-deep-dive (if version is known). **This step bridges recon and web.md** — the technology stack is the input that web.md needs to generate targeted hypotheses.

### Web surface mapping (crawl + content discovery on every live web host)
- **Signal**: You have live web hosts with identified technology stacks (from fingerprinting above).
- **Hypothesis**: The visible pages are a fraction of the real attack surface. Crawling finds linked-but-hidden pages. Directory brute-force finds paths that are not linked at all.
- **Verify**:
  1. **Crawl**: `katana`, `gospider`, `hakrawler`, or equivalent on every live host. Extract: URLs, forms, parameters, linked JS files, WebSocket endpoints, API routes.
  2. **Directory and file brute-force**: `ffuf`, `feroxbuster`, `gobuster`, or equivalent. Use a stack-specific wordlist: PHP → `raft-large-files.txt`; Java → `spring-boot-actuators.txt` + `WEB-INF/` paths; .NET → `aspnet-common.txt`; generic → SecLists `raft-large-directories.txt`. Recurse into discovered directories.
  3. **Parameter discovery**: `arjun`, `x8`, `paramspider`, or equivalent on key endpoints. Find hidden parameters that accept user input.
  4. Combine results with robots.txt / sitemap.xml paths (from §1) and archived URLs (from §3).
- **Confirm**: You find paths, endpoints, or parameters not reachable through normal browsing.
- **Escalate**: Every new path → ledger (type: endpoint). Forms and parameters → feed directly into web.md vulnerability hypotheses. Admin panels → default credential check. **This is the last recon step before handing off to web.md.** The combined ASL (domains + IPs + endpoints + tech stacks + credentials) is the input web.md needs.

### Full port scan on discovered assets
- **Signal**: You have IPs/hosts in the ledger from §1, §2, or §3.
- **Hypothesis**: Non-standard ports expose admin panels, debug interfaces, databases, BMC/IPMI, CI/CD systems, and monitoring dashboards not behind a WAF or CDN.
- **Verify**: Scan all TCP ports on high-value targets (`nmap -p- -sV --version-intensity 2`, `naabu -p -` for speed, `masscan -p0-65535` for bulk, or equivalent). For UDP, at minimum scan: 53 (DNS), 69 (TFTP), 111 (RPC), 123 (NTP), 161 (SNMP), 500 (IKE/IPsec), 623 (IPMI), 1434 (MSSQL Browser), 1900 (SSDP/UPnP), 5353 (mDNS).
- **Confirm**: You find services on non-standard ports that web-only recon did not reveal.
- **Escalate**: Open ports + banners → ledger (type: service). **Load `library/methodology/network-service-methodology--network-methodology-services`** for port-to-workflow routing, banner validation, and service-level triage.

### Default credentials on every login surface
- **Signal**: Port scan or web crawl reveals a login page, admin panel, database console, BMC interface, or management UI.
- **Hypothesis**: The service still uses factory default credentials. This is the single most common finding on internal assessments.
- **Verify**: Identify the product from banner / title / fingerprint → check default credentials:
  - https://default-password.info/
  - https://cirt.net/passwords/
  - https://www.passwordsdatabase.com/
  - https://github.com/ihebski/DefaultCreds-cheat-sheet
  - Your own knowledge of default credentials for the identified product
- **Confirm**: Default credential grants access.
- **Escalate**: Record as a finding → ledger (type: credential). If the service grants shell, database admin, file write, or mailbox access → stop and gate before post-auth actions.

### High-value non-web services to watch for
When you scan internal networks, pay special attention to:
- **IPMI/BMC** (UDP 623, TCP 443/17988): cipher 0 bypass, RAKP hash dump, default creds (`root/calvin`, `ADMIN/ADMIN`).
- **Databases** (3306, 5432, 1521, 1433, 6379, 27017, 9200): route to `techniques/database.md`.
- **CI/CD and DevOps** (8080 Jenkins, 3000 Gitea/Grafana, 5601 Kibana, 9090 Prometheus, 8200 Vault, 5000 Docker Registry): often deployed with no auth or default auth on internal networks.
- **Network devices** (22/23/80/443 on routers, switches, firewalls, load balancers): Cisco / MikroTik / Ubiquiti / Fortinet — default credentials and known CVEs.
- **Printers and embedded devices** (9100 JetDirect, 631 IPP, 161 SNMP): expose internal network topology via SNMP, stored documents, sometimes filesystem access.
- **ICS/SCADA** (502 Modbus, 47808 BACnet, 102 S7comm, 44818 EtherNet/IP): read-only triage only. Never write to industrial protocols without ICS-specific authorization.
- **Unknown services** (`tcpwrapped`, unrecognized banners on high ports): often admin UIs, debug endpoints, or custom applications. Do NOT skip them. See the Unknown Service Identification Protocol in `network-service-methodology`.
- **Identified component with version** (any library, firmware, CMS plugin, converter, IoT/ICS device): dispatch a background lane to `library/methodology/component-deep-dive--component-source-audit` for source acquisition, CVE/0day research, and stend verification.

**Extend with your own knowledge**: add any services you recognize from the target's technology stack, industry, or observed network behavior. Search the web for `<port> <banner>` when you encounter unfamiliar services.

---

## §5 Cyberspace search engines: advanced syntax

> FOFA / Quake / Hunter / ZoomEye datasets complement each other. Quake has the finest non-Web / ICS / unauthorized-service fingerprints. Hunter/SUMAP has the strongest ICP filing linkage. FOFA has broad Asian Web coverage plus the unique `fid` and `is_honeypot` fields. Use `==` for exact pivots. Swap field names across platforms.

> This section is most useful for China-region targets and for any target with assets in Asian hosting. For Western-only targets, §1 + §2 + §3 usually cover the same ground. Use this section when standard recon is not enough.

Every finding → ASL with `source: fofa` / `source: quake` / `source: hunter`.

#### Reverse-lookup all assets of an entity by ICP filing number
- **Signal**: You hold one target asset and need to expand from the enterprise-entity dimension. This is a unique capability of Chinese engines (Shodan/ZoomEye lack it).
- **Hypothesis**: The same ICP entity usually has many filed domains. The filing number can pull them all at once.
- **Verify**: Extract the filing number from a known site → Hunter `icp.number="<ICP-number>"`. Stack with `&& ip.port="8080"` to narrow exposed services. Quake/SUMAP have similar fields.
- **Confirm**: You find domains/IPs under that entity outside the initial scope.
- **Escalate**: New domains → ledger → restart §1→§4 cycle.

#### fid site-structure clustering
- **Signal**: The target deploys the same web application across multiple IPs/domains (mirrors, load-balanced nodes, SaaS multi-tenancy).
- **Hypothesis**: The `fid` field is generated from the overall site structure. It is more precise than `icon_hash`. It can pull out the whole cluster.
- **Verify**: Look up a known site to get its `fid` → pivot with FOFA `fid="<value>"`.
- **Confirm**: You pull out a cluster of same-source sites across IPs/domains.
- **Escalate**: Probe each node to find the weakest-protected one → ledger.

#### Honeypot and fraud data cleaning
- **Signal**: You are bulk-pulling assets of a framework and must avoid honeypots that trigger alerts. Common in Chinese red-team exercises (HVV).
- **Verify**: Append `&& is_honeypot=false && is_fraud=false` to FOFA queries. These fields are unique to Chinese engines.
- **Confirm**: The result set is cleaner after removing honeypot nodes and fake data.

#### Noise-reduction trio (foundation for precise pivots)
- **Signal**: Too many false positives when pivoting on certificates / titles / fingerprints.
- **Verify**:
  1. `==` forces exact case-sensitive matching: FOFA `domain=="qq.com"` / ZoomEye `title=="XXX admin"`.
  2. `!=` excludes redirect shells: `body!="Object moved" && title!="302"`.
  3. `ip_ports="80,161"` multi-port co-occurrence locates specific devices (e.g., network devices running Web + SNMP).
- **Confirm**: Result noise drops. Pivot hit rate improves.

#### Unique body string → find exposed origin servers (CDN-bypass supplement)
- **Signal**: The origin sits behind a CDN. Its front-end IP is hidden. But the origin may still return the same body on ports 80/8080/8443.
- **Hypothesis**: A unique string in the page (inline JS version, build hash, admin-panel marker) is searchable across the internet. It survives changes better than the favicon.
- **Verify**: Extract the unique string → FOFA `body="<unique-string>"` (drop host/domain limits) → verify candidate IPs with `curl -H "Host: target.com"`.
- **Confirm**: You hit the real origin IP.
- **Escalate**: Origin IP → ledger → skip the WAF → §4 (port scan).

#### Targeted discovery of test/staging/internal systems
- **Signal**: The target has test/staging environments. They are weakly protected, often hold real data, and are not behind a CDN.
- **Hypothesis**: Environment naming habits plus internal-system body markers can pull them out in bulk.
- **Verify**: FOFA `domain="target.com" && (host="uat"||host="dev"||host="pre"||host="staging"||title="test")`. Hunter `domain.suffix="target.com" && web.title="test environment"`.
- **Confirm**: You find a weakly protected non-production environment.
- **Escalate**: Test for missing authentication and default credentials → ledger.

---

## §6 Enterprise expansion: mini-programs / APPs / corporate ownership mapping

> This section is most useful for Chinese targets (WeChat mini-programs, ICP filings, Tianyancha corporate ownership). For non-Chinese targets, §1 "Enterprise expansion" covers the equivalent via Crunchbase / OpenCorporates / WHOIS.

> Recommended chain: company name → corporate ownership mapping → for each entity, reverse-lookup ICP filings / APPs / WeChat accounts / mini-programs → static extraction for backend APIs and AK/SK → feed backend domains/IPs back into §5 (cyberspace search engines) for expansion.

Every finding → ledger. Every new root domain → restart §1→§4.

#### WeChat mini-program wxapkg decompilation
- **Signal**: The target has a WeChat mini-program. Its backend API is often weaker-protected than the main site.
- **Hypothesis**: The mini-program package hardcodes backend API hosts, hidden domains, OSS/cloud keys, and unauthorized APIs.
- **Verify**:
  1. Open the mini-program in WeChat so it caches locally. New WeChat versions cache around `AppData\Roaming\Tencent\xwechat\radium\Applet\packages`. Old versions use `WeChat Files\Applet\wx{appid}\`.
  2. Check structure: single `__APP__.wxapkg` = main package. Multiple `.wxapkg` = subpackages (decompile all).
  3. Decompile: `unveilr` (handles subpackages automatically), `wedecode`, or `wxappUnpacker`.
  4. Search output for: domains, API endpoints, `ossAccessKeyId` / AK-SK, phone numbers, emails.
- **Confirm**: You extract undisclosed backend domains/APIs or usable AK/SK.
- **Escalate**: Domains → ledger. AK/SK → ledger (type: credential) → `aksk_tool` to enumerate cloud assets (see cloud.md).

#### APP asset reverse lookup + static extraction
- **Signal**: The target enterprise has mobile APPs (including forgotten old or sub-brand APPs).
- **Hypothesis**: Multiple APPs under the same entity each have their own backend assets. APK/IPA files hardcode domains, IPs, and AK-SK.
- **Verify**:
  1. Reverse-lookup all APPs: Qimai (qimai.cn) / Diandian (app.diandian.com) by developer. Aiqicha supplements from the software-copyright angle.
  2. Static extraction: `AppInfoScanner` (batch-extracts domains/IPs/URLs/AK-SK), `apkleaks` (regex scan for URIs/endpoints/secrets), MobSF (all-in-one), or equivalent.
- **Confirm**: You find independent backend APIs, third-party service domains, or cloud keys.
- **Escalate**: Backend domains/IPs → ledger → §5 (cyberspace search engines). APIs → web.md API fuzzing.

#### Corporate ownership mapping
- **Signal**: You cannot find all root domains and need to break through from the org-structure dimension. This is the standard opening move for Chinese SRCs (Security Response Centers).
- **Hypothesis**: Assets often hide under subsidiaries and affiliates. The ownership chain reveals domains, APPs, mini-programs, and official accounts.
- **Verify**:
  1. Ownership base: `EquityInfoer` pulls Tianyancha corporate ownership (parent-subsidiary / actual-controller chains; focus on 100% holdings).
  2. One-click aggregation: `ENScan_GO` aggregates Aiqicha / Tianyancha / Kuaicha APIs and outputs ICP filings + APPs + mini-programs + official accounts + holding relationships.
  3. Official noise reduction: `ICP_Query_Batch` queries MIIT directly to batch-check filings (including APP / mini-program filings).
- **Confirm**: You find assets under related entities outside the initial scope.
- **Escalate**: Each new entity/domain → ledger → restart §1→§4 cycle.

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, confirm applicability against the current hypothesis. When you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill. Do not force-fit.

- `library/recon-osint/dorking-and-archives--passive-intelligence-mining` (elite, 25/30) — **MANDATORY for every host.** Multi-engine dorking (Google/Bing/Yandex/DDG) + web archive mining (Wayback/CommonCrawl/URLTeam). Bing `ip:` co-hosting, Yandex `rhost:` subdomain discovery, archived credential search.
- `library/recon-osint/external-osint-arsenal--offensive-osint` (elite, 28/30) — Operational arsenal for external red-team and bug-bounty reconnaissance. Concrete wordlists (28 Swagger paths, 13 GraphQL paths, 35 high-ris
- `library/recon-osint/osint-methodology-pipeline--osint-methodology` (elite, 28/30) — Comprehensive OSINT methodology for external red-team operations and authorized attack-surface assessments. Covers the 5-stage recon pipelin
- `library/recon-osint/web-recon-pipeline--web2-recon` (elite, 26/30) — Web2 recon pipeline — subdomain enumeration (subfinder, Chaos API, assetfinder), live host discovery (dnsx, httpx), URL crawling (katana, wa
- `library/web-recon-js/ffuf-tool-reference--ffuf` (elite, 25/30) — ffuf web fuzzing — directory brute-forcing, file discovery, subdomain enum, param fuzzing, auth fuzzing w/ raw requests. Covers auto-calibra
- `library/web-recon-js/web-content-discovery--08-content-discovery` (elite, 25/30) — Fuzz directories, files, and parameters using ffuf, feroxbuster, arjun, paramspider, and x8. Use when the user has live hosts and needs to f
- `library/recon-osint/port-scanning-service-discovery--recon-active-network` (elite, 24/30) — Active network reconnaissance: host discovery, port scanning, service fingerprinting, banner grabbing, and OS detection. Use at the start of
- `library/recon-osint/wordpress-recon--wp-mass-recon` (elite, 24/30) — Batch WP recon: users, CORS, XMLRPC, leaks across domains.
- `library/recon-osint/ctf-osint--ctf-osint` (strong, 23/30) — Provides open source intelligence techniques for CTF challenges. Use when gathering information from public sources, social media, geolocati
- `library/recon-osint/passive-osint-domain-recon--recon-asset-discovery` (strong, 23/30) — Subdomain enumeration, CT logs, DNS record catalog, WHOIS/RDAP, and passive reconnaissance for authorized external recon.
- `library/recon-osint/full-recon-methodology--conducting-external-reconnaissance-with-osint` (strong, 22/30) — Conducts external reconnaissance using Open Source Intelligence (OSINT) techniques to map an organization''s external attack surface without
- `library/recon-osint/generic-recon-methodology--recon-playbook` (strong, 22/30) — Use when starting or restructuring an authorized external web and API assessment.
- `library/recon-osint/subdomain-enum--recon-subdomain-enum` (strong, 22/30) — Subdomain enumeration: passive sources (CT logs, third-party DBs), brute-force, permutation generation, DNS resolution. Covers subfinder, puredns, gotator, altdns, dnsx, httpx.
- `library/recon-osint/dns-enum-zone-transfer--performing-dns-enumeration-and-zone-transfer` (strong, 19/30) — DNS record enumeration, zone transfer attempts, subdomain brute-force, DNS infrastructure mapping.
- `library/recon-osint/js-secrets-endpoint-extraction--js-secrets-extraction` (strong, 22/30) — Analyze JS bundles and source maps for hardcoded secrets, API keys, JWTs, and internal endpoints
...45 more: `grep -i <keyword> library/INDEX.tsv | grep recon.md`
