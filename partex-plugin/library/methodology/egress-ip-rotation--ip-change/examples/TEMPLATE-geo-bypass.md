# Example: Geo-bypass walkthrough

End-to-end template. Replace `target.example.com` and country codes with the real engagement values.

## Scenario

Target `api.target.example.com` returns `451 Unavailable For Legal Reasons` to requests originating from US IPs. Program ROE explicitly permits testing from EU. Goal: confirm region-locked endpoint exposes auth-bypass vuln when accessed from inside the EU.

## Pre-flight (operator)

1. Re-read program brief and confirm:
   - VPN/anonymizing-proxy traffic NOT on the prohibited-techniques list
   - Target country not on a sanctioned-traffic denylist (no OFAC issues)
   - Country chosen aligns with the geography the program EXPECTS testing from
2. Snapshot baseline:

```bash
mullvad status --json | jq -r '.details.location.country'    # host country (truth)
openhunt ip status                                            # disconnected
```

## Connect to exit country

```bash
openhunt ip de
```

Expected output:

```
  ⚠ currently disconnected — connecting via 'de'
Connecting via 'de'...
  ✓ VPN connected
VPN status
  state:        connected
  country:      Germany
  city:         Frankfurt
  relay:        de-fra-wg-001
  exit IP:      185.213.155.x
  via Mullvad:  true
  kill-switch:  false
```

## Verify before hunting

```bash
openhunt ip status
```

Confirm `country: Germany`, `via Mullvad: true`. If `via Mullvad: false`, daemon connected to a relay marked as non-Mullvad-owned — uncommon, but worth flagging.

## Reproduce the geo-block from EU exit

```bash
ccurl recon GET https://api.target.example.com/v1/users
# Expect: 200 OK (or whatever non-451 status the EU exit unlocks)
```

If still 451 — target gates on something other than IP geolocation (e.g. `Accept-Language`, browser fingerprint, account region). Investigate header-based gating; VPN alone is insufficient.

## Hunt

Run normal Caido / ccurl / tooling. ALL traffic (Caido proxy, browser, ccurl, AWS CLI) routes through Mullvad-DE.

## Cleanup

```bash
openhunt ip clear
```

Expected:

```
  ✓ VPN disconnected
VPN status
  state:        disconnected
  country:      <host's real country>
  ...
  via Mullvad:  false
```

## Finding write-up notes

When filing the finding, document:

1. **Geographic vector** — note that the bypass required exit IP in country X
2. **Block mechanism** — IP geolocation, country header, or other discriminator (from response headers)
3. **Reproduction steps** — operator must include the VPN/exit-country requirement so triagers can reproduce
4. **Scope confirmation** — quote the ROE clause permitting VPN use

## When this template doesn't apply

- Target blocks by rate-limit (429, decays after cooldown) → not an egress-IP problem; back off / reduce request rate
- Target blocks Mullvad ASN explicitly → try a different country whose Mullvad relays use residential-ISP ASN, or escalate to an operator-managed residential proxy
