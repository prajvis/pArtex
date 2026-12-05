# Example: WAF / IP-Reputation Rotation Walkthrough

End-to-end template for the case where your egress IP is on a WAF denylist at engagement start (or burns mid-hunt). Replace `target.example.com` with the real in-scope host.

## Scenario

Engagement boots. Director runs baseline reachability probe on the first in-scope target:

```bash
ccurl recon HEAD https://target.example.com/
```

Response: `403 Forbidden`, body contains `Access Denied` + `Reference #18.<hex>.<unix>.<hex>`, `Server: AkamaiGHost`. Director then probes a second unrelated in-scope target:

```bash
ccurl recon HEAD https://other-target.example.com/
```

Response: `403`, body `<title>...Cloudflare...</title>` + `cf-mitigated: block`. Two distinct CDNs blocking on cold visits from the same host → host-IP reputation issue, not target-specific.

## Decision: ip-change reset

Verify it isn't rate-limit (host is freshly booted, no prior requests — eliminates rate-limit by definition). Verify it isn't geo (target serves US/global, host is in a normal region). Both 403s are reputation-based. Trigger `ip-change`.

## Pre-flight (operator-confirmable)

```bash
mullvad status                # confirm daemon is up
mullvad account get           # confirm account active + expiry future-dated
openhunt ip status             # baseline (likely disconnected)
```

ROE check: confirm program permits VPN exit-IP change. Most programs allow Mullvad; some prohibit anonymizing proxies — if prohibited, escalate to operator for residential-proxy path instead.

## First flip

```bash
openhunt ip us
```

Expected output:

```
  ⚠ currently disconnected — connecting via 'us'
Connecting via 'us'...
  ✓ VPN connected
VPN status
  state:        connected
  country:      USA
  city:         New York
  relay:        us-nyc-wg-301
  exit IP:      <new IP>
  via Mullvad:  true
  kill-switch:  false
```

## Re-probe both targets

```bash
ccurl recon HEAD https://target.example.com/
ccurl recon HEAD https://other-target.example.com/
```

### Case A: both return 200/301/302
Reputation reset worked. Proceed with hunt. Log the exit IP + country to engagement notes for finding reproducibility.

### Case B: one or both still blocked
Mullvad's US relay providers (e.g. M247 / Tzulo) may also be on the WAF denylist. Cycle:

```bash
openhunt ip is              # 1984 ehf — Iceland, often clean ASN
ccurl recon HEAD https://target.example.com/
ccurl recon HEAD https://other-target.example.com/
```

If still blocked, cycle once more:

```bash
openhunt ip ch              # Privex / DataPacket — Switzerland
```

### Case C: all 2-3 country cycles still blocked
WAF denylists Mullvad ASN globally. Stop cycling. Escalate:

1. Operator-managed residential proxy
2. Coordinate with program for hunter-IP whitelist

Do not cycle indefinitely — 2-3 attempts and escalate.

## Hunt

Once at least one country flip recovers baseline access, run the normal pipeline:

- Caido proxy traffic routes through Mullvad
- ccurl probes route through Mullvad
- Discord webhooks for findings → also route through Mullvad (no leak)

## Finding write-up notes

If a finding is filed during a rotation session, include in the reproduction notes:

1. **Exit-IP context** — Mullvad relay hostname + IP at the time of the finding (from `mullvad status --json`)
2. **Why rotated** — the original block signature (CDN + reference code)
3. **Country chosen** — and rationale (latency, ASN reputation, owned-relay preference)
4. **Caveat for triager** — "host's natural IP was WAF-blocked; finding reproduced from Mullvad <country> exit. Triager may need similar exit-IP positioning."

## Cleanup

```bash
openhunt ip clear
```

Confirm:

```
  ✓ VPN disconnected
VPN status
  state:        disconnected
  ...
  via Mullvad:  false
```

## When this template doesn't apply

- Block decays after 60s cool-off → rate-limit, not reputation. IP rotation won't help; back off / reduce request rate.
- Block only on specific target (other in-scope targets pass) → target-specific WAF rule (e.g., path-based, header-based), not host-IP reputation. Investigate the rule trigger; rotation will not help.
- Block keyed on TLS fingerprint (JA3/JA4) or User-Agent rather than IP → no rotation fixes this. Investigate non-IP fingerprinting (`caido-mode` for traffic capture + replay with adjusted fingerprint).
