---
name: recon-web-discovery
description: >
  Web application surface discovery. After hosts and ports are known,
  enumerate web content: technology fingerprinting, directories, pages,
  parameters, virtual hosts, JS endpoints, robots/sitemap, well-known URIs.
  Triggers: web recon, content discovery, directory brute force, ffuf,
  feroxbuster, gobuster, wfuzz, virtual host fuzzing, vhost enum, parameter
  fuzzing, JS endpoint extraction, technology fingerprinting, whatweb,
  wappalyzer, wafw00f, aquatone, screenshot, web crawling.
version: 1.0.0
action_class: passive
gate_required: none
maturity_level: practical_v1
review_status: peer_reviewed
---

# Web Application Discovery

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

## Philosophy
Active recon found ports 80/443/8080/8443 open. That's the start of web discovery, not the end. The actual attack surface is **paths, parameters, and virtual hosts** — and operators routinely miss 80% of it because they ran one wordlist against `/` and called it done.

Discipline:
1. **Fingerprint first** (server + framework + WAF) — wordlist choice depends on stack.
2. **Crawl before brute-force** — robots.txt, sitemap, JS files, and the app's own links surface real paths the wordlist will never guess.
3. **Recurse on hits** — every directory you find is a new root to fuzz.
4. **Don't forget vhosts** — a single IP often serves multiple apps via `Host:` header. Subdomain enum (DNS) and vhost fuzzing (Host header) are different and complementary.
5. **Filter the noise** — `-fs/--filter-size`, `-fc/--filter-code`, `-mr/-mc/match-*` flags exist because the response size of "not found" varies per app.

---

## Phase 1 — Technology Fingerprinting

Before brute-forcing, learn the stack. PHP target → fuzz `.php` extensions; .NET target → `.aspx`/`.asmx`; Java → `.jsp`/`.do`/`.action`.

```bash
# whatweb — fast, works against single host or list
whatweb -a3 https://<TARGET> -v

# wappalyzer (CLI / browser ext)  → component versions
wappalyzer https://<TARGET>

# Manual: HTTP response headers (Server, X-Powered-By, X-AspNet-Version, Set-Cookie patterns)
curl -sI https://<TARGET> | grep -iE 'server|x-|set-cookie'

# wafw00f — detect WAF before noisy fuzzing (wordlist may need rate limiting)
wafw00f https://<TARGET> -v

# Cookie patterns reveal stack:
#   PHPSESSID → PHP   |   JSESSIONID → Java   |   ASP.NET_SessionId → .NET
#   ci_session → CodeIgniter   |   _laravel_session → Laravel
```

---

## Phase 2 — Crawl Before Brute-Force

```bash
# Always check these first — free intel, no fuzzing needed
curl -s https://<TARGET>/robots.txt
curl -s https://<TARGET>/sitemap.xml
curl -s https://<TARGET>/.well-known/security.txt
curl -s https://<TARGET>/.well-known/openid-configuration
curl -s https://<TARGET>/.git/config              # git directory exposure
curl -s https://<TARGET>/.env                     # framework env file leak
curl -s https://<TARGET>/.DS_Store                # macOS dev artifact

# katana — modern fast crawler (ProjectDiscovery)
katana -u https://<TARGET> -d 5 -jc -kf all -o crawl.txt

# gospider — alternative, parallel, includes JS
gospider -s https://<TARGET> -d 3 -t 10 -o gospider-out

# hakrawler — fast, very simple
echo https://<TARGET> | hakrawler -d 3 -subs
```

### JS-endpoint mining (highest yield from a crawl)
```bash
# linkfinder — extract endpoints from JS files (paths, API URIs)
python3 linkfinder.py -i https://<TARGET> -o cli

# subjs — pull JS URLs from a host list, then feed to linkfinder
echo https://<TARGET> | subjs | sort -u > js_urls.txt
xargs -n1 -P10 -I{} python3 linkfinder.py -i {} -o cli < js_urls.txt
```

### CeWL — wordlist from the site itself
The app's own pages are the best wordlist for that app.
```bash
cewl -m 5 --lowercase -d 3 -w site_words.txt https://<TARGET>
```

---

## Phase 3 — Directory & Content Fuzzing

### feroxbuster (recommended default — Rust, fast, recursion-aware)
```bash
feroxbuster -u https://<TARGET> -t 50 -d 3 -x php,html,txt \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
```

### ffuf (most flexible filter language)
```bash
# Standard directory fuzz
ffuf -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt:FUZZ \
     -u https://<TARGET>/FUZZ -mc 200,204,301,302,307,401,403 -recursion -recursion-depth 2

# Filter by response size when 404 returns 200 OK with a soft-404 page
ffuf -w wordlist.txt:FUZZ -u https://<TARGET>/FUZZ -fs 1234     # filter size 1234

# Filter by line/word count instead
ffuf -w wordlist.txt:FUZZ -u https://<TARGET>/FUZZ -fl 50 -fw 200
```

### gobuster (simpler, slower than ffuf/feroxbuster)
```bash
gobuster dir -u https://<TARGET>/ -w /usr/share/dirb/wordlists/common.txt -t 30 -x php,html,txt
```

### Page Fuzzing (extension discovery on a known basename)
```bash
# Fuzz extensions on /index<EXT>
ffuf -w /usr/share/seclists/Discovery/Web-Content/web-extensions.txt:FUZZ \
     -u https://<TARGET>/indexFUZZ -mc 200
```

### Recursive Fuzzing (manual control)
```bash
ffuf -w /opt/SecLists/Discovery/Web-Content/directory-list-2.3-small.txt:FUZZ \
     -u https://<TARGET>/FUZZ -recursion -recursion-depth 1 -e .php -v
```

---

## Phase 4 — Parameter Fuzzing

### GET parameters
```bash
ffuf -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt:FUZZ \
     -u 'https://<TARGET>/api/admin.php?FUZZ=key' -fs <NORMAL_404_SIZE>
```

### POST parameters
```bash
ffuf -w burp-parameter-names.txt:FUZZ \
     -u https://<TARGET>/api/admin.php -X POST \
     -d 'FUZZ=key' -H 'Content-Type: application/x-www-form-urlencoded' \
     -fs <NORMAL_404_SIZE>
```

### JSON body parameter fuzzing (modern APIs)
```bash
ffuf -w params.txt:FUZZ \
     -u https://<TARGET>/api/v1/endpoint -X POST \
     -H 'Content-Type: application/json' \
     -d '{"FUZZ":"test"}' -fc 400,422
```

### Arjun — automated parameter discovery (smart, handles JSON/XML/forms)
```bash
arjun -u https://<TARGET>/api/admin.php -m GET --stable
arjun -u https://<TARGET>/api/admin.php -m POST -t 10
```

### x8 — fast parameter miner with diff-based detection
```bash
x8 -u https://<TARGET>/api/admin.php -w params.txt
```

---

## Phase 5 — Virtual Host Fuzzing

A VHost is a different site served by the same IP, distinguished only by `Host:` header. Subdomain DNS enum will not find vhosts that don't have public DNS records — vhost fuzzing will.

### Establish baseline (404 response shape for an invalid vhost)
```bash
curl -s -I -H "Host: defnotvalid.<DOMAIN>" https://<TARGET_IP> | grep -iE 'content-length|status'
```

### ffuf vhost fuzzing
```bash
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt:FUZZ \
     -u https://<TARGET_IP> -H "Host: FUZZ.<DOMAIN>" \
     -fs <BASELINE_404_SIZE>
```

### gobuster vhost mode
```bash
gobuster vhost -u https://<TARGET_IP> -w subs.txt --domain <DOMAIN> --append-domain
```

---

## Phase 6 — Visual Recon (Screenshots at Scale)

When you've discovered hundreds of hosts/vhosts, screenshots are the fastest triage.

```bash
# aquatone — classic, headless Chrome screenshots + HTML report
cat live_hosts.txt | aquatone -out ./aquatone -screenshot-timeout 1000

# gowitness — modern, faster, Go
gowitness file -f live_hosts.txt --threads 10
gowitness report serve         # browse output

# eyewitness — broader fingerprinting + creds default checks
eyewitness --web -f live_hosts.txt -d eyewitness-out
```

The HTML report sorts visually similar pages together — admin login pages cluster, default-install pages cluster, custom apps stand out.

---

## Phase 7 — File Upload Extension Fuzzing (when an upload endpoint exists)

```bash
# Capture an upload request to upload.req, swap the extension to FUZZ
ffuf -request upload.req -request-proto https \
     -w /usr/share/seclists/Fuzzing/extensions-most-common.fuzz.txt -mr 'success'
```

---

## MITRE ATT&CK Mapping

| Technique | ATT&CK ID |
|-----------|-----------|
| Active Scanning: Vulnerability Scanning | T1595.002 |
| Active Scanning: Wordlist Scanning | T1595.003 |
| Search Victim-Owned Websites | T1594 |
| Gather Victim Network Information: Network Topology | T1590.004 |

---

## Pitfalls

1. **Soft 404s break wordlist scans.** Many apps return 200 OK with a "page not found" body. Always identify the soft-404 baseline (size / line count / word count) and filter on it (`-fs/-fl/-fw`).

2. **Rate matters — both ways.** Default ffuf `-t 40` will tip a small WAF or shared host into rate-limit mode, after which everything looks 403. Drop to `-t 10` and add `-p 0.1` (request delay) on production. Conversely, on private CTF/lab boxes you can crank to `-t 200`.

3. **Wordlist size is rarely the bottleneck — wordlist *fit* is.** Don't fuzz `directory-list-megaultimate.txt` against a Spring Boot admin API; use `actuator-endpoints.txt`. SecLists organises by app/framework — match the stack identified in Phase 1.

4. **JS endpoint extraction beats wordlist brute-force on modern SPAs.** A React/Vue app's API surface is in the bundle, not the URL space. Crawl + linkfinder + manual review of `app.[hash].js` is higher yield than 1M-line wordlist runs.

5. **Vhost baseline drift.** If you fuzz vhosts and the baseline 404 size *changes mid-scan*, the app is doing dynamic content (timestamp, CSRF token) — switch from `-fs` to `-fl` (lines) or `-fw` (words) which are usually stable.

6. **Burp / Caido scope misconfig.** When you proxy fuzzers through Burp, a misconfigured target scope sends every fuzz hit to Burp's logger and bloats the project file in minutes. Either turn off proxying for fuzzers, or set a tight Burp scope first.

7. **Recursive scans run forever on misconfigured targets.** A symlink loop, calendar app, or generated path can trap feroxbuster in infinite recursion. Set `-d 2` or `-d 3` and `--time-limit 30m` until you trust the target.

---

## OPSEC Notes

- **Artifacts left:** every fuzz tool has a recognisable User-Agent. Set `-H 'User-Agent: Mozilla/5.0 ...'` on engagements where blending matters.
- **Noise level:** brute-force directory scans at default thread counts trigger generic "WebApp Scanner" signatures in any modern WAF and most SIEM rule packs. Common signatures: `WEB-MISC` (Snort), `App-WordlistScanner` (Cloudflare), `dirbuster` UA strings.
- **Defender visibility:** access-log spikes from a single source IP, hits to long lists of known wordlist paths (`/admin`, `/.git`, `/config.php.bak`) in a short window.
- **Lower-noise alternative:** crawl + JS endpoint mining + wordlists derived from the site itself (cewl) produce far fewer 404s and look much more like a real client.

---

## Detection Note (Blue Team)

What a defender with proper tooling sees:
- WAF logs: high 404 rate, recognisable wordlist tokens (`/wp-admin`, `/.git/HEAD`, `/.env`, `/phpinfo.php`).
- IDS/WAF signatures: `ET WEB_SPECIFIC_APPS dirbuster`, Cloudflare `OWASP Path-Traversal` rules.
- Auth-protected endpoints: spike in `401`/`403` from one IP — easy to baseline-alert on.
- Vhost fuzzing leaves identical-IP-different-Host log patterns rare in normal traffic.

