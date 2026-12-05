# IP Change — Overview

## Concept

`ip-change` covers TWO problem domains via one mechanism (Mullvad exit flip):

1. **Geo-discrimination bypass** — target gates on visitor country.
2. **Host-IP reputation reset** — host's egress IP is on a WAF denylist (cloud-provider IP block previously abused, Mullvad ASN burnt mid-engagement, host IP scored low by IP-rep vendors like Spamhaus/Cisco Talos/Akamai Client Reputation/CrowdSec).

The mechanism is a VPN exit-IP flip: `openhunt ip <CC>` performs a one-time,
system-wide exit change — country-accurate, residential or datacenter depending
on the chosen relay.

## Block taxonomy (geo + reputation)

Targets gate by country OR IP reputation in several distinguishable ways:

| Signal | Mechanism | Detection | Domain |
|---|---|---|---|
| HTTP 451 | Explicit "Unavailable For Legal Reasons" status | Status code obvious | Geo |
| 403 + country header | Cloudflare `CF-IPCountry`, AWS Geo, custom WAF | `curl -I` shows country header on block | Geo |
| Silent 404 / blank page | Origin routes by country but masks the block | Test from known-good country, diff response | Geo |
| Feature-flag denial | App responds 200 but disables feature | Diff feature set between countries | Geo |
| Locale-specific redirect | `Accept-Language` + IP combine | Compare `/en` vs `/de` paths from different exits | Geo |
| Akamai `Access Denied` | Client Reputation score + bot fingerprint | HTML body `Reference #<hex>` on `GET /`, no auth path | Reputation |
| Cloudflare 1006/1015/1020 | IP-rep banlist, ASN denylist, custom firewall rule | Status 403 + `cf-mitigated: block` header OR challenge page on first visit | Reputation |
| Imperva/Incapsula block | IP threat-intel feed + behavioral score | Block page + `X-Iinfo` header, error code `16` (IP rep) or `40` (custom) | Reputation |
| Sucuri firewall | Subscriber-managed IP denylist + signature engine | `Access Denied - Sucuri Website Firewall` body | Reputation |
| AWS WAF managed rules | `AWSManagedRulesAmazonIpReputationList`, `AWSManagedRulesAnonymousIpList` | 403 on `GET /` with no rule-name disclosed, generic block page | Reputation |
| Generic CDN 403 on cold visit | Cloud-provider IP block scored as datacenter/abuse | Multiple distinct in-scope targets all return 403 on `GET /` from same host | Reputation (host-side, not target-specific) |

## When to use ip-change

**Geo-bypass:**
- Target is country-discriminating (any geo signal above)
- Single, sustained hunting session from one geography
- Need a specific exit country (Mullvad relay countries, not limited to cloud regions)

**Reputation reset:**
- Egress IP landed on a low-reputation pool — multiple in-scope targets WAF-block on first contact (cloud-provider IP block was previously abused, not target-specific behavior)
- Mid-hunt reputation degradation — target started 200, transitioned to WAF block without correlated rate-limit signals (429)
- Need residential-looking ASN to escape datacenter-IP denylists (some Mullvad relays sit behind residential ISPs — see `mullvad-techniques.md` provider notes)

## When NOT to use ip-change

- Target blocks by rate-limit (one IP, many requests, 429 status, decays over time) → this is not an egress-IP problem. Rate-limit ≠ reputation: rate-limit decays after cooldown; reputation persists. Back off / reduce request rate; an IP swap won't help.
- Target enumerates VPN/Tor exit-node databases (returns block specifically because IP is a known VPN exit, regardless of reputation) → Mullvad public ranges may be flagged; escalate to a residential-proxy provider (operator-managed, out of scope for this skill).

## Distinguishing reputation from rate-limit (critical decision branch)

| Test | Rate-limit response | Reputation response |
|---|---|---|
| First-ever request from this IP | 200 (no history) | Block (preexisting denylist hit) |
| Wait 60s then resend `GET /robots.txt` | 200 (window expired) | Same block (no time-based decay) |
| `Retry-After` header present | Often yes | Rarely |
| Status code | 429 (or 503 w/ Retry-After) | 403 / challenge page |
| Affects multiple unrelated targets from same host | No (per-target) | Yes (host-IP signal travels) |

Reputation → use `ip-change`. Geo → use `ip-change` with specific country. Rate-limit → not an egress-IP problem (back off / reduce request rate).

## Mullvad architecture (Linux)

- Daemon: `mullvad-daemon` systemd service, runs as root
- CLI: `/usr/bin/mullvad`, talks to daemon via dbus, no `sudo` needed for status/connect/disconnect/relay-set
- Transport: WireGuard userspace by default (kernel module also supported); OpenVPN available via `mullvad relay set tunnel-protocol openvpn`
- Routing: system-wide policy routes injected when connected — affects every process, no per-app split-tunnel by default (see `mullvad split-tunnel` for advanced)
- DNS: Mullvad daemon hands out its own DNS resolvers by default → no DNS leaks
- Kill-switch: `mullvad lockdown-mode set on` blocks ALL traffic when VPN drops — operator-set, skill leaves alone
- Identity: account number only (no email/password). `mullvad account get` shows expiry.

## Relay inventory format

`mullvad relay list` output is hierarchical (3-level indent):

```
Country (cc)
	City (city-code) @ lat°N, lon°W
		hostname-format (ipv4, ipv6) - hosted by Provider (rented|owned)
```

- Country headers: column-0, 2-letter ISO in parens
- City lines: tab-indented, 3-letter city code in parens
- Hostnames: double-tab-indented, with full IPv4/IPv6 and provider note

Country list filter: `mullvad relay list | grep -E '^[A-Z]'` (used by `openhunt ip list`).

## Verification model

`openhunt ip` reads `mullvad status --json` for state:

```json
{
  "state": "connected",
  "details": {
    "location": {
      "country": "Germany",
      "city": "Frankfurt",
      "hostname": "de-fra-wg-001",
      "ipv4": "185.213.155.x",
      "ipv6": "2a03:...",
      "mullvad_exit_ip": true
    },
    "locked_down": false
  }
}
```

The daemon reports the relay's exit IP directly — no external IP-echo HTTP probe needed. Probing `api.ipify.org` or similar would be out-of-scope under `.claude/rules/ccurl.md` (egress chokepoint, blocked by `director-compliance-guard.py` in specialist contexts).

## State transitions

```
disconnected → connecting → connected → disconnecting → disconnected
                    ↘           ↓             ↓
                     error ←────┘             error
```

`mullvad connect --wait` blocks until `connected` or `error`. `openhunt ip` wraps with `timeout 30` for safety.

## Failure modes seen in the wild

- Account expired → `mullvad connect` errors with daemon log entry; CLI exits non-zero
- Relay maintenance → connect succeeds, but daemon may pick adjacent relay in same country; verify via `mullvad status` hostname
- IPv6 fallback paths → some hosts bypass IPv4 tunnel via IPv6 if Mullvad's IPv6 routes aren't installed; check `ip -6 route show` if leaks suspected
- Browser WebRTC leaks → browser may expose host IP via STUN; disable WebRTC for sensitive tests
