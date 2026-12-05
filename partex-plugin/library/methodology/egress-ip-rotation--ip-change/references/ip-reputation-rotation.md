# IP Reputation Rotation

Companion to `ip-change-overview.md`. Focused on WAF/reputation block detection + rotation strategy. When your egress lands on a poor-reputation cloud IP or burns its exit during hunting, `openhunt ip <CC>` swaps the egress IP via Mullvad. Same tool, different problem domain than geo-bypass.

## Why host IPs go bad

The host often runs on a cloud provider (AWS / GCP / Azure / DO / Hetzner / etc.). The IP block assigned by the provider has a history independent of this engagement:

- Previous tenant abused the IP (scraping, brute-forcing, mailing) → IP added to vendor denylists (Spamhaus DROP, Cisco Talos, AbuseIPDB, IP-rep'd by CrowdSec, FireHOL).
- Provider's entire ASN flagged "datacenter" by reputation scorers (Akamai Client Reputation, Cloudflare's IP intelligence, Imperva ThreatRadar) → targets running default-config WAF block all datacenter ranges.
- Mullvad's WireGuard exits are public knowledge → some WAFs maintain "anonymizing proxy" denylists keyed on Mullvad ASN.

Result: targets return WAF block on the FIRST request, before any abusive behavior. This is reputation, not behavior — rotation fixes it.

## Block signatures (how to recognize)

### Akamai

- Body: `Access Denied` + `You don't have permission to access "<url>" on this server.` + `Reference #<hex>.<hex>.<unix>.<hex>` or `Reference&#32;&#35;18.<hex>...`
- Status: 403
- Header: `Server: AkamaiGHost` (sometimes `Server: AkamaiNetStorage`)
- Trigger: Client Reputation score below threshold, Bot Manager detection, or IP on customer-managed denylist
- Distinguishing: appears on `GET /` with NO cookies, NO auth, NO prior requests from this IP

### Cloudflare

- Error code: `1006` (IP banned), `1010` (browser integrity fail), `1015` (rate-limit), `1020` (custom firewall rule)
- Body: HTML page with `Cloudflare Ray ID: <id>` and `cf-error-code` div
- Header: `cf-mitigated: block` (newer CF) or `cf-ray: <id>-<colo>`
- Status: 403 (block) or 503 (challenge interstitial)
- JS challenge: body contains `__cf_chl_jschl_tk__` or `cf_chl_opt`
- Trigger: IP threat score, ASN block, WAF rule match
- Distinguishing: `1015` decays (rate-limit), others persist (reputation/policy)

### Imperva / Incapsula

- Body: `Request unsuccessful. Incapsula incident ID: <id>` or block page with `_Incapsula_Resource`
- Header: `X-Iinfo: <hex>` and `X-CDN: Incapsula`
- Error codes in body: `16` (IP reputation), `40` (custom rule), `30` (WAF signature)
- Status: 403
- Distinguishing: `X-Iinfo` decodes (privately) to incident metadata — researchers can extract block reason class

### Sucuri

- Body: `<title>Sucuri WebSite Firewall - Access Denied</title>` + `Access Denied - Sucuri Website Firewall`
- Header: `Server: Sucuri/Cloudproxy` or `X-Sucuri-ID: <id>`
- Status: 403
- Trigger: IP denylist (manual or signature-based)

### AWS WAF

- Body: generic `<html><body><h1>403 ERROR</h1>...The request could not be satisfied.</body></html>` (default block action page)
- Headers: `Server: CloudFront` or origin server, `x-amz-cf-id: <id>`, `x-amzn-RequestId: <id>`
- Status: 403
- Managed rule IDs (when disclosed in response): `AWSManagedRulesAmazonIpReputationList`, `AWSManagedRulesAnonymousIpList`, `AWSManagedRulesCommonRuleSet`
- Distinguishing: AWS rarely discloses the matched rule in the response body (security-by-obscurity); identify via `x-amz-cf-id` + CloudFront edge node, plus correlation with public AWS WAF managed-rules denylists

### Fastly

- Body: `<title>Fastly error: unknown domain</title>` (config) OR custom block page from customer
- Header: `Server: Fastly` or `x-served-by: <fastly-id>`
- Status: 403 (block) or 503 (origin fetch fail)
- Trigger: customer VCL rules; varies per tenant

### Generic CDN reputation block (cloud-provider IP block burnt)

- Multiple distinct in-scope targets return 403 on `GET /` from the same host
- Different CDNs (Akamai on target A, CF on target B, Imperva on target C) all blocking
- Status pages of targets show "operational"
- Vendor independence + multi-target correlation = host-side problem (IP reputation), NOT target-side

## Rotation strategy

### First flip — pick fast country
Latency matters; if the engagement is bound to a specific geo, honor it. Otherwise pick nearest Mullvad exit:

```bash
openhunt ip us         # or de, gb, se — whichever is geographically close
openhunt ip status     # confirm "via Mullvad: true" + new exit IP
```

### Re-probe
```bash
ccurl recon HEAD https://target.example.com/
```

Expect non-block status (200/302/301). If still blocked, cycle.

### Cycle countries
Different Mullvad relay providers run different ASNs. Some are residential ISPs (better reputation), others datacenters (often flagged). Cycle through 2-3 countries:

```bash
openhunt ip de      # likely M247 / Tzulo (datacenter)
openhunt ip is      # 1984 ehf (residential-ish, often clean)
openhunt ip ch      # Privex / Datapacket
```

After 2-3 country cycles without success, the WAF likely denylists Mullvad's full ASN catalog. Escalate paths:

1. **Residential proxy provider** (BrightData, Oxylabs, IPRoyal) — out of scope for this skill; operator-managed integration
2. **Coordinate with program** — some programs explicitly whitelist hunter IPs on request

### Provider hints for selecting countries

Mullvad relay providers vary by country (subject to change — verify with `mullvad relay list -v`):

- **Datacenter-heavy**: M247 (many DE/UK/RO relays), 31173 (SE), Tzulo (US)
- **Mixed / residential-friendly**: 1984 (IS), DataPacket (CH), Privex (multiple)
- **Self-owned Mullvad nodes**: marked `(owned)` in `mullvad relay list` — these are typically datacenter but not third-party

For reputation reset against aggressive WAFs, prefer countries where Mullvad uses non-M247, non-31173 providers.

## Verification after rotation

```bash
openhunt ip status
# Confirm:
#   state: connected
#   via Mullvad: true
#   country: <chosen>
#   exit IP: <new IP — different from previous>
```

Then re-probe baseline:

```bash
ccurl recon HEAD https://target1.example.com/   # was blocked
ccurl recon HEAD https://target2.example.com/   # was blocked
```

If 2+ unrelated targets recover after rotation, host-IP reputation was the cause. Proceed with hunt. Persist `mullvad status --json` output to engagement notes for reproduction.

## Operator notes

- Mullvad ASN exposure: targets running "block known anonymizing services" rules WILL block Mullvad systematically. No country flip fixes that. Escalate to residential proxy or operator-whitelist.
- Cycling exits during a finding's reproduction window may invalidate triage — log the exit IP per finding so the triager can reproduce from a comparable network position.
- `openhunt ip clear` between engagements is good hygiene — leaves the host's natural IP for non-target traffic (Discord webhooks, package updates).

## Failure-to-rotate recovery

| Symptom | Likely cause | Action |
|---|---|---|
| `openhunt ip <CC>` exits non-zero | Mullvad account expired, daemon crashed, no relay available | `mullvad account get` (expiry), `systemctl status mullvad-daemon`, `mullvad relay list \| grep <CC>` |
| Connects but `via Mullvad: false` | Connected to partner relay (third-party hosted) | Cycle to country where Mullvad has owned relays (`mullvad relay list -v` shows `(owned)`) |
| Connects, re-probe still blocked, fingerprint unchanged | Block keyed on something other than IP (UA, JA3, header order) | NOT a reputation problem — investigate non-IP fingerprinting; consult `caido-mode` or browser-impersonation tools |
| All countries blocked | Target denylists Mullvad ASN globally | Escalate to a residential-proxy provider (operator-managed) |
