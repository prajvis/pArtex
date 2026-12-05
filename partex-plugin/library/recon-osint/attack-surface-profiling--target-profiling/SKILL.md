---
name: target-profiling
description: "Attack surface profiling and structured target dossier. Use after initial recon to analyze, prioritize, and organize discovered assets into an actionable attack plan. Complements discovery skills — this skill analyzes and triages, it does not scan."
category: recon
---

# Attack Surface Profiling

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

> This skill is a lens, not a boundary: it suggests where to look, never where to stop. Target behavior outranks any written pattern.

## Goal

Transform raw recon data into a prioritized attack plan with a structured target dossier.

## Signals (when to use)

- You have completed initial recon and have subdomains, ports, fingerprints
- You need to organize multi-source data into an actionable plan
- A team engagement requires a shared target profile
- You need to identify information gaps before proceeding to exploitation

---

## Mandatory checks

Every step below is **required**. Do not skip any step. Within each step, use the suggested tools **or any equivalent** that achieves the same outcome. After completing the prescribed actions in a step, **extend with your own knowledge and web search for current techniques** relevant to what you discovered.

---

### 1. Data aggregation

**Objective:** Assemble all prior recon output into a single working dataset.

Collect the following categories from previous recon phases. If a category is missing or sparse, note it as an information gap (see Step 6) and, if tooling is available, perform a targeted supplement.

| Data category | Sources (tool or equivalent) | Required fields |
|---|---|---|
| Subdomains | `subfinder`, `amass`, `ksubdomain`, certificate transparency logs, or equivalent | FQDN, resolution status, IP |
| Open ports & services | `naabu`, `nmap`, `masscan`, or equivalent | IP, port, protocol, service banner |
| HTTP fingerprints | `httpx`, `whatweb`, `wappalyzer`, `curl -sI`, or equivalent | URL, status code, title, tech stack, TLS info |
| DNS records | `dig`, `dnsx`, `host`, or equivalent | A, AAAA, CNAME, MX, TXT, NS |
| Known vulnerabilities | Prior vuln scan output, `nuclei` results, or equivalent | Host, vuln ID, severity, affected component |
| WHOIS / ASN data | `whois`, BGP lookups, or equivalent | Registrant, ASN, netblock, registration dates |

**Do this now:**
1. List every asset discovered so far, grouped by the categories above.
2. For each asset, note the **source** (which tool/phase produced it) and the **confidence** (confirmed vs. inferred).
3. De-duplicate: merge records that refer to the same host/service discovered by different tools.
4. Flag any category where you have zero or only single-source data — these are preliminary information gaps.

*Extend with your own knowledge and web search for current techniques. For example, search for recently disclosed data sources for the target's industry or TLD.*

---

### 2. Tech stack mapping

**Objective:** Understand the technology landscape so you can predict vulnerability classes and identify blast radius.

**Do this now:**
1. **Inventory the stack.** For every discovered HTTP service, record: web server, application framework, CMS/platform, programming language, JavaScript libraries, CDN/WAF, and any identifiable middleware (e.g., reverse proxy, message queue, cache).
2. **Classify the architecture:**
   - **Unified framework** (e.g., the majority of hosts run Spring Boot, or all sites are WordPress): a single vulnerability in the shared component may affect all hosts. Flag this as a force-multiplier finding.
   - **Mixed / heterogeneous stack**: each service must be assessed individually. Group services by shared components for efficient testing.
3. **Version mapping.** Where version strings are available (HTTP headers, `/favicon.ico` hashes, error pages, `X-Powered-By`, `/wp-login.php` source), record the exact version. Where only the product name is known, note the version as **unknown — needs fingerprinting**.
4. **Identify end-of-life / unpatched software.** Cross-reference discovered versions against:
   - Vendor EOL announcements
   - CVE databases (NVD, Mitre, vendor advisories)
   - Known-exploited-vulnerability catalogs (e.g., CISA KEV)
   - Search the web for `"<product> <version>" CVE` or `"<product> <version>" exploit`

*Extend with your own knowledge and web search for current techniques. If you recognize a product, recall its common weaknesses even if no CVE was found yet.*

---

### 3. Exposure tiering

**Objective:** Classify every discovered service into a risk tier so the attack plan targets the highest-value assets first.

Apply the following tiers. When a service matches multiple tiers, assign it to the **highest** (most critical) tier it qualifies for.

#### Critical — attack first

These assets offer the shortest path to significant compromise. Prioritize them above everything else.

| Pattern | Examples | Why critical |
|---|---|---|
| Admin / management panels | Paths containing `admin`, `manager`, `console`, `dashboard`, `_admin`, `wp-admin`, `phpmyadmin`, `adminer` | Direct administrative access; often weak auth |
| Development / staging / test environments | Hostnames or paths containing `dev`, `staging`, `test`, `qa`, `uat`, `sandbox`, `preprod` | Typically weaker security controls, may share credentials or databases with production |
| Exposed database ports | `3306` (MySQL), `5432` (PostgreSQL), `6379` (Redis), `27017` (MongoDB), `1433` (MSSQL), `5984` (CouchDB), `9200`/`9300` (Elasticsearch) | Direct data access; often no auth or default creds |
| CI/CD and DevOps systems | Jenkins, GitLab, Gitea, Harbor, Argo CD, Drone, TeamCity, SonarQube | Code execution, secret exposure, supply chain pivot |
| Remote management interfaces | SSH on non-standard ports, RDP (`3389`), VNC (`5900`), IPMI (`623`), iLO/iDRAC web interfaces | Direct host-level access |

#### High — attack second

| Pattern | Examples | Why high |
|---|---|---|
| Components with known CVEs | Old versions of Spring, Struts, Log4j, Apache Tomcat, WordPress plugins, jQuery < 3.5.0, Exchange/OWA | Existing public exploits; exploitation may be scripted |
| Login / authentication pages | `/login`, `/signin`, `/auth`, `/sso`, OAuth endpoints, HTTP Basic Auth prompts | Possible weak passwords, default credentials, brute-force, credential stuffing |
| API endpoints | `/api/`, `/v1/`, `/graphql`, `/swagger`, `/openapi.json`, `/rest/` | May lack authentication, expose sensitive data, or allow injection |
| File upload / file management | Upload forms, WebDAV, FTP (`21`), SFTP | Path to code execution via unrestricted upload |

#### Medium — assess after high-tier targets

| Pattern | Examples | Why medium |
|---|---|---|
| Standard web applications | Custom web apps without obvious known-vuln components | Require manual testing (SQLi, XSS, IDOR, etc.) |
| Email infrastructure | SMTP (`25`/`465`/`587`), IMAP/POP3, OWA, webmail portals | Social engineering entry point, credential phishing, internal relay |
| VPN / remote access portals | Cisco AnyConnect, Fortinet, Pulse Secure, GlobalProtect, WireGuard | Entry point via credential attack or known VPN CVEs |
| Network services | SNMP (`161`), LDAP (`389`/`636`), Kerberos (`88`), NTP (`123`) | Information disclosure, lateral movement enablers |

#### Low — document but deprioritize

| Pattern | Examples | Why low |
|---|---|---|
| CDN-fronted static resources | Assets served entirely through Cloudflare, Akamai, Fastly with no origin bypass | Attack surface is the CDN, not the target |
| Brochure / informational-only websites | Marketing pages, blogs with no login, static HTML | Minimal interaction surface |
| Parked or redirect-only domains | HTTP 301/302 to a primary domain, domain parking pages | No application logic to attack |

**Do this now:**
1. Assign every discovered service to a tier.
2. Produce a table: `Host | Port | Service | Version | Tier | Rationale`.
3. Sort the table by tier (Critical first).

*Extend with your own knowledge and web search for current techniques. Some services may have recently disclosed weaknesses that elevate their tier.*

---

### 4. Default credentials audit

**Objective:** For every discovered service that presents a login interface or authenticated management port, check whether default or commonly-known credentials exist.

This check is **mandatory** for every login surface discovered in Steps 1–3. Do not skip this step even if you believe the target has changed defaults.

**Procedure for each login surface:**

1. **Identify the product and version** (from Step 2).
2. **Consult all of the following sources** for default credentials for the identified product:
   - <https://default-password.info/>
   - <https://cirt.net/passwords/>
   - <https://www.passwordsdatabase.com/>
   - <https://github.com/ihebski/DefaultCreds-cheat-sheet>
   - Your own knowledge of default credentials for the product (many products ship with well-known defaults like `admin:admin`, `admin:password`, `tomcat:tomcat`, `root:root`, `guest:guest`, product-specific defaults, etc.)
   - Web search: `"<product name>" default credentials` or `"<product name>" default password`
3. **Record results** in this format for each service:

   ```
   Service: [product name + version]
   Host: [host:port]
   Default credentials found:
     - Source: [source name/URL]
       Username: [username]
       Password: [password]
       Notes: [any context — e.g., "factory default", "only if setup wizard was skipped"]
   Default credentials from model knowledge:
     - [username]:[password] — [context]
   Status: [NOT YET TESTED / TESTED-SUCCESS / TESTED-FAILED / NOT APPLICABLE]
   ```

4. **Common products to watch for** (non-exhaustive — extend with your own knowledge):
   - **Web servers/middleware:** Apache Tomcat (`tomcat:tomcat`, `admin:admin`), JBoss/WildFly, WebLogic (`weblogic:welcome1`), GlassFish
   - **Databases:** MySQL (`root:<empty>`), PostgreSQL (`postgres:postgres`), MongoDB (no auth by default), Redis (no auth by default), Elasticsearch (open by default)
   - **Network equipment:** Cisco (`cisco:cisco`), MikroTik (`admin:<empty>`), Ubiquiti, Fortinet, pfSense
   - **CI/CD:** Jenkins (setup wizard bypass), GitLab (`root:5iveL!fe`), Grafana (`admin:admin`), SonarQube (`admin:admin`)
   - **CMS/Platforms:** WordPress (no universal default, but check if setup was completed), Drupal, Joomla
   - **Printers / IoT / IPMI:** Many have vendor-specific hardcoded credentials
   - **Monitoring:** Nagios, Zabbix (`Admin:zabbix`), Prometheus (often no auth), Kibana (often no auth)

*Extend with your own knowledge and web search for current techniques. New products ship with new defaults; recently deployed appliances are especially likely to retain them.*

---

### 5. Network topology inference

**Objective:** Infer the target's internal network structure from external observations to identify lateral movement opportunities and segmentation weaknesses.

**Do this now:**

1. **IP grouping.** Cluster discovered IPs by `/24` subnet (or the smallest observed netblock from ASN/WHOIS data).
   - Hosts in the same `/24` are likely in the same datacenter, VPC, or network segment.
   - Hosts in different `/24`s under the same ASN may still be in the same facility but on separate VLANs.
   - Hosts on different ASNs suggest multi-cloud, multi-hoster, or CDN distribution.

2. **CDN bypass detection.** If some hosts resolve to CDN IPs but others resolve to origin IPs:
   - Origin IPs can be probed directly, bypassing WAF/CDN protections.
   - Record any origin IP as a **Critical** finding — it changes the effective attack surface.
   - Check: DNS history (e.g., SecurityTrails), certificate transparency, direct IP headers (`X-Forwarded-For` misconfigurations).

3. **Internal/external boundary mapping.** Look for indicators of mixed internal-external exposure:
   - Internal hostnames or IPs leaked in HTTP headers, HTML comments, JavaScript, error messages, or DNS records (`10.x.x.x`, `172.16–31.x.x`, `192.168.x.x`).
   - VPN or bastion hosts alongside public-facing services — these are potential lateral movement bridges.
   - Services that respond differently from internal vs. external perspectives (e.g., SSRF candidates).

4. **Subnet role inference.** Where enough data points exist, infer subnet purposes:
   - `10.0.1.x` cluster contains only web servers → likely **web tier**
   - `10.0.2.x` cluster contains database ports → likely **data tier** with intended network isolation
   - `10.0.3.x` cluster contains CI/CD, monitoring → likely **management tier**
   - Document these inferences as hypotheses, not facts. Mark confidence level.

5. **Shared hosting / co-tenancy.** If multiple unrelated domains resolve to the same IP:
   - Identify whether this is shared hosting, a load balancer, or a reverse proxy.
   - Shared hosting may enable cross-tenant attacks.

*Extend with your own knowledge and web search for current techniques. Cloud-specific patterns (AWS VPC layout, Azure subnet conventions, GCP project structure) may refine your inferences.*

---

### 6. Information gap identification

**Objective:** Explicitly list what you do NOT know, so the engagement can decide whether to invest more recon before moving to exploitation.

**Check for each of these common gaps:**

| Gap type | How to detect | Suggested follow-up |
|---|---|---|
| **Single-source subdomains** | All subdomains came from one tool (e.g., only `subfinder`) | Run additional sources: certificate transparency, DNS brute-force, web crawling/spidering, Google dorking, `amass` with multiple data sources |
| **Incomplete port coverage** | Only default top-1000 ports were scanned | Full-range scan (`1–65535`) with `masscan`, `nmap -p-`, `naabu -p -`, or equivalent |
| **High-port services hidden** | No scanning above port 30000 | Targeted scan of `30000–65535`; services like development servers, debug interfaces, and management consoles commonly hide on high ports |
| **Missing version data** | Product identified but version unknown | Active fingerprinting: banner grabbing, `/favicon.ico` hash, error page analysis, specific endpoint probing (e.g., `/version`, `/server-info`) |
| **No vulnerability correlation** | Assets identified but not checked against CVE databases | Run `nuclei`, `nmap --script vuln`, or manual CVE lookup for each identified product+version |
| **Shallow OSINT** | No search for leaked credentials, paste sites, GitHub repos, S3 buckets | Expand OSINT: breach databases, GitHub/GitLab dorking, cloud storage enumeration, Wayback Machine |
| **DNS zone not fully enumerated** | Only forward lookups performed | Attempt zone transfer (`dig axfr`), reverse DNS sweeps on discovered subnets, DNS record type enumeration (SRV, NAPTR, CAA) |
| **Unknown WAF/CDN configuration** | CDN detected but bypass not attempted | CDN origin discovery techniques, WAF fingerprinting, rule bypass testing |
| **No internal network intelligence** | No internal IPs, hostnames, or topology clues found | Review HTML source, JS files, error messages, and HTTP headers for leaked internal information |

**Do this now:**
1. Review your data from Steps 1–5 against each gap type above.
2. For each gap found, record: the gap, its impact on the engagement, and the recommended follow-up action.
3. Prioritize gaps that would change the attack plan if filled (e.g., missing full-port scan on a critical host is higher priority than missing OSINT on a low-tier brochure site).

*Extend with your own knowledge and web search for current techniques. Gap types evolve as infrastructure evolves — cloud-native environments have different blind spots than traditional on-premises setups.*

---

## Extend with your own knowledge

After completing all six mandatory checks above, use your own knowledge of the target's technology stack and current threat landscape to:

- **Add vendor-specific attack paths** you know about (e.g., specific Tomcat manager deployment attacks, Spring Boot Actuator exposure, WordPress REST API user enumeration)
- **Identify CVEs relevant to discovered versions** even if no scanner flagged them
- **Suggest technology-specific misconfigurations** (e.g., S3 bucket policies, Firebase rules, GraphQL introspection left enabled, `.git` or `.env` exposure)
- **Search the web for recent advisories** affecting discovered components — new CVEs are published daily
- **Apply threat-intelligence context** — is the target's industry currently under a specific campaign? Are there known APT TTPs that match the observed infrastructure?

---

## Completion criteria

The profiling step is complete when you have produced **all five** of the following deliverables:

1. **Asset inventory** — every discovered domain, IP, port, service, and version in a structured table
2. **Tech stack overview** — framework/middleware/CMS distribution, unified vs. mixed architecture assessment, EOL/unpatched component flags
3. **Attack priority list** — every service assigned to a risk tier (Critical/High/Medium/Low), sorted by priority, with default credential audit results for every login surface
4. **2–3 recommended attack paths** — each path includes: entry point, technique, expected outcome, prerequisites, and rationale for why this path is promising
5. **Information gaps list** — each gap includes: what is missing, how it affects the attack plan, and the specific follow-up recon action recommended

If any deliverable is incomplete, state which one and why before marking the profiling as done.

---

## Related skills

- **recon pipeline skills** — produce the input data this skill analyzes (subdomain enumeration, port scanning, fingerprinting)
- **recon-scope-triage** — apply ownership and scope triage BEFORE this profiling step to ensure you only profile in-scope assets
