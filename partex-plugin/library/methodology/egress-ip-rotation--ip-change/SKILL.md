---
name: ip-change
description: "Use when hitting geo-blocks (HTTP 451, region-locked endpoints, country-restricted feature flags) OR WAF/IP-reputation blocks against the host's egress IP (Akamai 'Access Denied' / reference code, Cloudflare 1006/1015/1020, Imperva/Incapsula 16/40, Sucuri block, generic CDN 403 on baseline `GET /`). One-time exit-IP swap via Mullvad."
tags: [worker]
---

# IP Change (Geo Bypass + IP Reputation Reset)

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

One-time VPN exit-IP flip via Mullvad. Two use cases:

1. **Geo-bypass** — country-discriminating targets (HTTP 451, region-locked features).
2. **IP-reputation reset** — host's egress IP already burnt (Akamai/Cloudflare/Imperva block on baseline requests, before any hunting even starts). New Mullvad relay = new egress IP, often clean ASN reputation.

System-wide tunnel: ALL host traffic routes through Mullvad while connected.

## When to Use This

**Geo-fenced behavior:**
- **HTTP 451** (Unavailable For Legal Reasons)
- **Region-locked API endpoint** — 404/403 keyed off country header
- **Country-restricted IdP/SSO** redirect
- **Sanctioned-region 403** — Cloudflare `CF-IPCountry` mismatch
- **Geo-fenced feature flag** — EU-only consent flow, US-only payment rail
- **Program ROE requires testing from specific geography**

**Host-IP reputation / WAF block** (engagement-start or mid-hunt):
- **Akamai** — `Access Denied` HTML + `Reference #<hex>` (no auth involvement, hits on `GET /`)
- **Cloudflare** — challenge / 1006 / 1015 / 1020 / `cf-mitigated: block` header
- **Imperva / Incapsula** — block page + `X-Iinfo` header, error code 16 (IP reputation) or 40
- **Sucuri** — `Access Denied - Sucuri Website Firewall` body
- **AWS WAF / generic CDN** — 403 on baseline `GET /` with no auth, no path-based reason
- **Egress IP landed on a poor-reputation pool** — multiple in-scope targets returning WAF blocks on first contact (cloud provider's IP block previously abused, not target-specific)
- **Mid-hunt rep degradation** — same target started 200, now returning WAF block after N requests (unrelated to rate-limit; rate-limit returns 429, reputation returns 403/challenge)

## Quick Start

```bash
# Geo-bypass: pick country
openhunt ip de         # exit via Germany

# IP reputation reset: pick any country (often nearest = lowest latency)
openhunt ip us
openhunt ip status     # confirm new exit
# re-probe target — if still WAF-blocked, cycle to different country:
openhunt ip se         # exits change relay → new egress IP
openhunt ip clear      # disconnect when done

# openhunt ip not working (no-op, hang, wrong country, command missing)?
# drop to raw mullvad CLI:
mullvad relay set location de && mullvad connect --wait   # change exit IP
mullvad status --json | jq -r '.details.location.ipv4'    # confirm
```

## Decision Tree

| Need | Tool | Why |
|---|---|---|
| One-time geography flip | `openhunt ip <CC>` (this skill) | Country-accurate exit |
| Host IP already WAF-blocked (Akamai/CF/Imperva block on baseline `GET /`) | `openhunt ip <CC>` (this skill) | New Mullvad exit = new IP = bypass reputation list |
| Datacenter ASN flagged by target | Try different country in `mullvad relay list` | Some Mullvad relays = residential ISPs, others = datacenter |
| New Mullvad exit ALSO blocked | Cycle: `openhunt ip <CC2>`, then `<CC3>` | Mullvad ASN range may be denylisted at WAF; rotating through different countries hits different relay providers/ASNs |

## Methodology

### Geo-bypass path
1. Confirm program ROE permits VPN use (see Operator Responsibility below)
2. Pick exit country from program scope or vuln context
3. `openhunt ip <CC>` — daemon connects, system-wide tunnel up
4. `openhunt ip status` — verify country + relay + exit IP from daemon (no external HTTP probe)
5. Run hunt as normal — ccurl, browser, Caido proxy auto-route through tunnel
6. `openhunt ip clear` when done — restores normal egress

### IP-reputation reset path (Akamai/CF/Imperva block on baseline requests)

1. Confirm WAF block signature ≠ rate-limit (429) ≠ auth (401) ≠ geo (451). Reputation = persistent 403/challenge on `GET /` with no auth, no path correlation, no recent request volume.
2. Confirm ROE permits VPN exit-IP change (most programs allow; some prohibit anonymizing proxies — check).
3. `openhunt ip <CC>` — any country acceptable; pick nearest for latency, or pick country whose Mullvad relay providers are known residential ISPs (see `mullvad-techniques.md`).
4. `openhunt ip status` — confirm `via Mullvad: true` and note new exit IP.
5. Re-probe target with `ccurl recon HEAD <url>`. Expect non-block status.
6. **If still blocked**: cycle to different country (`openhunt ip <CC2>`). Mullvad ASN range may be on the WAF's denylist; different country = different relay provider = different ASN. After 2-3 country cycles without success, escalate to residential-proxy path (out of scope for this skill — flag to operator).
7. `openhunt ip clear` when engagement ends.

**Rate-limit vs reputation distinguishing test**: send `GET /robots.txt` (or `/favicon.ico`) once after a 60s cool-off. Rate-limit = 200. Reputation = same WAF block as before. Reputation does not decay over short windows; rate-limit does.

## Command Reference

```
openhunt ip <CC>           Connect via country (2-letter ISO: de, us, gb, se ...)
openhunt ip status         Show state + country + relay + exit IP
openhunt ip clear          Disconnect (alias: disconnect)
openhunt ip list           List available countries
openhunt ip help           Show help
```

## Fallback: raw mullvad CLI (when `openhunt ip` fails)

`openhunt ip` = thin wrapper over `mullvad`. If it no-ops, hangs, honors wrong country, or `openhunt: command not found` — drop to raw `mullvad` to change exit IP directly.

```bash
mullvad relay set location <CC>            # set country constraint (ISO-2 or 'any')
mullvad connect --wait                     # connect, block until state=connected
mullvad status --json | jq -r '.details.location | "\(.country) \(.city) \(.ipv4)"'
mullvad status --json | jq -r '.details.location.mullvad_exit_ip'  # true = behind Mullvad
mullvad reconnect --wait                   # still blocked? new relay, same country
mullvad relay set location <CC2> && mullvad connect --wait   # or different country/ASN
mullvad disconnect --wait                  # clear when done
```

`openhunt ip → mullvad` mapping: `openhunt ip <CC>` = `relay set location <CC>` + `connect --wait`; `openhunt ip status` = `status --json`; `openhunt ip clear` = `disconnect --wait`; `openhunt ip list` = `relay list`. Full help + failure ladder: [mullvad-cli-help](references/mullvad-cli-help.md).

See [ip-change-overview](references/ip-change-overview.md) for geo-block + WAF-reputation taxonomy and tool-selection rationale. See [ip-reputation-rotation](references/ip-reputation-rotation.md) for WAF block signatures (Akamai/CF/Imperva/Sucuri/AWS WAF) and rotation strategy. See [mullvad-cli-help](references/mullvad-cli-help.md) for the raw `mullvad` CLI fallback when `openhunt ip` fails (help output + `openhunt ip → mullvad` mapping + failure ladder). See [mullvad-techniques](references/mullvad-techniques.md) for advanced Mullvad CLI options (multihop, kill-switch, DNS, protocol selection). End-to-end walkthroughs: [examples/TEMPLATE-geo-bypass.md](examples/TEMPLATE-geo-bypass.md) (geo) and [examples/TEMPLATE-waf-reputation-rotate.md](examples/TEMPLATE-waf-reputation-rotate.md) (reputation reset).

## Side Effects

System-wide tunnel affects ALL host traffic while connected:

- `ccurl` probes → routed via Mullvad exit (target sees VPN country)
- Discord webhooks (finding-handoff alerts) → routed via Mullvad
- Browser, Caido proxy, every host process

Drop tunnel with `openhunt ip clear` when geo-bypass or reputation-reset session no longer needed. See `.claude/rules/ccurl.md` for egress chokepoint semantics and `.claude/rules/discord-webhooks.md` for alert handling.

## Operator Responsibility

**Program policy check required.** Some bug-bounty programs explicitly prohibit VPN, Tor, or anonymizing-proxy traffic against in-scope targets; others require testing from specific geographies. Before invoking `openhunt ip <country>`, the operator MUST confirm the program's rules of engagement permit VPN exit-IP changes and that the chosen country is not on a sanctioned-traffic denylist. Violations risk bounty forfeiture and account bans. This tool is a capability, not a license — same standard as `openhunt captcha` (see `lessons/captcha-handling/`).

## Important Notes

- One-time exit change, NOT per-request rotation.
- Verification is daemon-side via `mullvad status --json` — no external IP-echo probe (would be out-of-scope under ccurl scope guard).
- Kill-switch (`mullvad lockdown-mode`) left at operator-set value. Skill does not toggle.
- DNS settings (`mullvad dns set`) left at operator-set value. Skill does not toggle.
- Country code = 2-letter ISO 3166 alpha-2 (lowercase enforced; CLI auto-lowercases).
- VPN affects egress only — bug-bounty targets see VPN exit IP, NOT the host's normal address.
- Mullvad CLI uses dbus to the running daemon — no `sudo` required.
- Reserved subcommands (`status`, `clear`, `disconnect`, `list`, `help`) are matched before the 2-letter country glob, so no collision possible.
