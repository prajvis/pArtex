---
name: recon-subdomain-enum
description: >
  Subdomain enumeration. Discover the target's full DNS surface via passive
  sources (CT logs, third-party DBs), brute-force, permutation generation,
  and DNS resolution. Output: validated, live subdomain list, ready for web
  recon and active scanning.
  Triggers: subdomain enum, subdomain brute force, dnsenum, fierce, dnsrecon,
  amass, subfinder, findomain, assetfinder, puredns, gotator, altdns,
  dnsx, httpx, second-round permutation, takeover, CNAME pivot.
version: 1.0.0
action_class: passive
gate_required: none
maturity_level: practical_v1
review_status: peer_reviewed
---

# Subdomain Enumeration

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

## Philosophy
A target's *real* attack surface is in subdomains the operator wasn't told about — staging, dev, internal-named, M&A leftovers, abandoned cloud assets. Subdomain enumeration is the bridge between passive OSINT and active scanning.

The discipline:
1. **Two passes are mandatory.** First pass: passive sources (CT logs, third-party DBs). Second pass: DNS brute-force on a live, resolvable wordlist plus permutation generation off the discoveries.
2. **Resolve everything.** A name in CT logs that doesn't resolve today is still useful (historical), but only resolved hosts go into active recon scope. Use `dnsx` or `puredns` against a known-good resolver list.
3. **Filter wildcards.** Many domains return `*.target.com → 1.2.3.4`. Without wildcard filtering, every brute-force attempt looks alive. `puredns` does this natively; bare `dnsenum` does not.
4. **Iterate.** Permutations off discovered subdomains (`api-staging.target.com → api-staging-eu.target.com`) reveal organisationally-related names no static wordlist contains.

---

## Phase 1 — Passive Aggregation

```bash
# Subfinder (ProjectDiscovery) — uses 30+ passive sources, fastest one-shot
subfinder -d <DOMAIN> -all -silent -o subs_passive.txt

# Amass passive (slower, but covers some sources subfinder misses)
amass enum -passive -d <DOMAIN> -o amass_passive.txt

# Findomain — Rust, very fast, free CT-focused
findomain -t <DOMAIN> -u findomain_subs.txt

# Assetfinder — minimal but reliable
assetfinder --subs-only <DOMAIN> > assetfinder_subs.txt

# Merge all passive results
cat subs_passive.txt amass_passive.txt findomain_subs.txt assetfinder_subs.txt \
    | sort -u > subs_all_passive.txt
wc -l subs_all_passive.txt
```

---

## Phase 2 — Direct Certificate Transparency Queries

Useful when subfinder's CT plug-in misses something or you need historical/time-windowed views.

```bash
# crt.sh JSON
curl -s "https://crt.sh/?q=%25.<DOMAIN>&output=json" \
  | jq -r '.[].name_value' | sed 's/\\n/\n/g' | sort -u > subs_crtsh.txt

# Last 30 days only (catch new infrastructure)
DATE_30=$(date -u -d "30 days ago" +%Y-%m-%dT%H:%M:%S)
curl -s "https://crt.sh/?q=%25.<DOMAIN>&output=json" \
  | jq -r --arg d "$DATE_30" '.[] | select(.entry_timestamp > $d) | .name_value' \
  | sort -u > subs_crtsh_recent.txt

# Censys CT search (richer filters, free API key)
censys search "names: <DOMAIN>" --pages 5 -o subs_censys.txt
```

---

## Phase 3 — DNS Brute-Force (Active)

Wordlist-based discovery for names that never appeared in CT or other passive sources.

### Resolver hygiene first
```bash
# Get a fresh good-resolver list (trickest/resolvers, public-dns)
wget -q https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt -O resolvers.txt

# Validate them — never trust an old static list
puredns resolve - --resolvers resolvers.txt --write-massdns out.txt < /dev/null
# Or: dnsvalidator -tL resolvers.txt -threads 100 -o resolvers_valid.txt
```

### puredns (recommended — wildcard-aware, fast, mass-resolves)
```bash
puredns bruteforce \
  /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt <DOMAIN> \
  -r resolvers_valid.txt -w subs_pure.txt
```

### dnsenum (classic, includes recursion)
```bash
dnsenum --enum <DOMAIN> \
  -f /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt -r
```

### shuffledns (ProjectDiscovery — pairs with massdns)
```bash
shuffledns -d <DOMAIN> -w subs_wordlist.txt -r resolvers_valid.txt \
  -mode bruteforce -o subs_shuffle.txt
```

### gobuster dns mode
```bash
gobuster dns -d <DOMAIN> -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt \
  -t 30 -r 1.1.1.1 -o subs_gobuster.txt
```

---

## Phase 4 — Permutation / Smart Generation (Second Round)

After Phase 1+3, you have a list of real subdomains. Use them as seeds for permutation — `prod.api.target.com` → `dev.api.target.com`, `api-eu.target.com`, `api-staging.target.com`.

### gotator (recommended, very fast)
```bash
gotator -sub subs_seed.txt -perm permutations.txt -depth 1 -numbers 5 -mindup -adv > subs_perm_candidates.txt

# Then resolve the candidates
puredns resolve subs_perm_candidates.txt -r resolvers_valid.txt -w subs_perm.txt
```

### altdns (classic, slower but well-known)
```bash
altdns -i subs_seed.txt -o subs_altdns.txt \
       -w /usr/share/seclists/Discovery/DNS/altdns-words.txt -r -s subs_altdns_resolved.txt
```

### dnsgen
```bash
cat subs_seed.txt | dnsgen - > subs_dnsgen_candidates.txt
puredns resolve subs_dnsgen_candidates.txt -r resolvers_valid.txt -w subs_dnsgen.txt
```

---

## Phase 5 — Zone Transfer (Always Try, Almost Always Fails — But Sometimes Wins)

```bash
# Find authoritative nameservers
NS=$(dig +short NS <DOMAIN> | head -1)

# Attempt AXFR
dig @$NS <DOMAIN> AXFR

# fierce — also tries zone transfer + brute force
fierce --domain <DOMAIN>

# dnsrecon — broader: AXFR, brute, reverse, srv
dnsrecon -d <DOMAIN> -t std,brt,axfr,srv -D /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt
```

If AXFR succeeds, you usually don't need Phase 3/4 — the DNS server hands you every record.

---

## Phase 6 — Resolve and Probe

Final filter: keep only subdomains that resolve AND respond on web ports.

```bash
# Combine all phases
cat subs_all_passive.txt subs_pure.txt subs_perm.txt subs_crtsh*.txt | sort -u > subs_combined.txt

# Mass-resolve with dnsx (active probing — produces ip + status)
dnsx -l subs_combined.txt -resp -silent -o subs_resolved.txt

# Filter live HTTP/HTTPS endpoints
httpx -l subs_resolved.txt -silent -title -tech-detect -status-code -o subs_live.txt
```

---

## Phase 7 — Subdomain Takeover Detection

A subdomain CNAME pointing to an unclaimed cloud resource (Heroku app, S3 bucket, GitHub Pages site, AWS ELB) is a classic takeover candidate. Worth running on every engagement.

```bash
# subjack — established, decent fingerprint database
subjack -w subs_resolved.txt -t 100 -timeout 30 -ssl -c fingerprints.json -v

# nuclei takeover templates — best maintained, most comprehensive
nuclei -t http/takeovers/ -l subs_live.txt -o takeovers.txt

# subzy — simpler, modern alternative
subzy run --targets subs_live.txt
```

A confirmed takeover is a finding by itself; combined with cookie scope on the parent domain it can become full session hijack against `*.target.com`.

---

## MITRE ATT&CK Mapping

| Technique | ATT&CK ID |
|-----------|-----------|
| Gather Victim Network Information: DNS | T1590.002 |
| Search Open Technical Databases: DNS/Passive DNS | T1596.001 |
| Search Open Websites/Domains | T1593 |
| Active Scanning: DNS | T1595 |

---

## Pitfalls

1. **Wildcard records make brute-force look 100% successful.** Always validate: `dig random-12345.<DOMAIN>`. If it resolves, the domain has a wildcard. Use `puredns` (which detects wildcards) or filter by resolved IP frequency afterward.

2. **Stale resolver lists tank everything.** A resolver list six months old is half-broken; another quarter return SERVFAIL on rate-limit. Refresh from `trickest/resolvers` per engagement, validate before using.

3. **Massdns/puredns rate limits hurt the resolver, not you.** At 10K QPS you're DDoSing public resolvers and your resolution accuracy collapses to noise. 1000-2000 QPS is the practical sweet spot for puredns.

4. **CT logs include hostnames the target's own DNS has since deleted.** These don't resolve — but the *names* still tell you the org's naming conventions, perfect seeds for permutation generation in Phase 4.

5. **Permutation explodes wordlist size.** Naive altdns + 1000-line wordlist + 50 seeds → 25 million candidate domains. Filter the permutation list (gotator's `-mindup -adv` are good starting flags) before resolution.

6. **Subdomain enum is *out of scope* on many engagements.** "*.<domain>.com" sounds in-scope but engagement contracts often only cover specific subdomains. Confirm before active brute-force or takeover testing.

7. **The same subdomain may resolve to different IPs on different DNS providers.** GeoDNS, anycast, and CDN setups mean `dnsx` against 1.1.1.1 produces different output than against 8.8.8.8. For full coverage, rotate resolvers.

---

## OPSEC Notes

- **Passive Phase 1 + 2:** zero queries to target's own DNS. Invisible to defender DNS logs.
- **Active Phase 3/4/6:** queries hit public resolvers, which then hit target's authoritative NS. Target's NS sees a *spike* of queries (often thousands per second). Spread over time + multiple resolvers if covertness matters.
- **AXFR attempts:** a single `dig AXFR` is small and ignored, but several SOC platforms alert on AXFR attempts from non-allow-listed IPs.
- **Takeover scanning:** subjack/nuclei make HTTP requests to every candidate; logged on the *cloud-provider* side (S3, Heroku, etc.), not the target side.

---

## Detection Note (Blue Team)

What a defender with proper tooling sees:
- Authoritative DNS query spikes — 10K+ queries per minute for nonexistent subdomains, single source IP path through public resolvers.
- AXFR requests from unexpected sources (most BIND configs already log + alert on this).
- New CT log entries are *the defender's* recon tool too — properly run blue teams monitor crt.sh for their own domain.
