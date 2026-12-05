# Mullvad CLI techniques

Reference for advanced operations beyond the `openhunt ip <CC>` happy path. Most operations require an active Mullvad account (`mullvad account get` returns an `Expires at:` line in the future).

## Relay selection

### By country / city / hostname

```bash
mullvad relay set location de                     # any DE relay
mullvad relay set location de fra                 # any DE-Frankfurt relay
mullvad relay set location de fra de-fra-wg-001   # specific hostname
```

City + hostname codes come from `mullvad relay list`. Hostname format varies by protocol (`-wg-` for WireGuard, `-ovpn-` for OpenVPN).

### Tunnel protocol

```bash
mullvad relay set tunnel-protocol wireguard       # default, faster
mullvad relay set tunnel-protocol openvpn         # legacy, more bypass-friendly on hostile networks
mullvad relay set tunnel-protocol any             # let daemon choose
```

WireGuard recommended unless target network blocks UDP 51820 (OpenVPN runs over TCP 443 with port-share).

### Multihop (entry + exit)

```bash
mullvad relay set tunnel wireguard --use-multihop on
mullvad relay set tunnel wireguard --entry-location se   # enter via Sweden
mullvad relay set location de                            # exit via Germany
```

Adds latency, masks exit-relay correlation. Use when threat model includes correlation between Mullvad's network and the target.

### Bridge mode (OpenVPN only)

```bash
mullvad relay set tunnel-protocol openvpn
mullvad bridge set state on
```

OpenVPN traffic goes through a Shadowsocks bridge — useful where Mullvad endpoints are themselves blocked.

## Status parsing

`mullvad status --json` returns structured state. Extract fields with `jq`:

```bash
# State only
mullvad status --json | jq -r '.state'

# Location (when connected, exit relay; when disconnected, host's real location)
mullvad status --json | jq -r '.details.location | "\(.country) / \(.city) / \(.hostname // "—")"'

# Exit IP (daemon-side, no external HTTP)
mullvad status --json | jq -r '.details.location.ipv4'

# Behind Mullvad? (true only when state=connected)
mullvad status --json | jq -r '.details.location.mullvad_exit_ip'

# Kill-switch state
mullvad status --json | jq -r '.details.locked_down'
```

State values: `disconnected`, `connecting`, `connected`, `disconnecting`, `error`.

## Connection lifecycle

```bash
mullvad connect                  # async — returns immediately, daemon connects in background
mullvad connect --wait           # blocks until state=connected or error
mullvad disconnect               # async
mullvad disconnect --wait        # blocks until state=disconnected
mullvad reconnect                # cycle: disconnect → connect with current relay setting
```

`openhunt ip` wraps both with `timeout 30` (connect) / `timeout 15` (disconnect) for resilience against daemon hangs.

## Kill-switch (lockdown mode)

```bash
mullvad lockdown-mode get
mullvad lockdown-mode set on     # block ALL traffic if VPN drops
mullvad lockdown-mode set off
```

When `on`, host has no internet during reconnects. Reduces leak risk; raises connectivity risk if daemon crashes. Operator-set — `openhunt ip` does not toggle.

## DNS leak protection

```bash
mullvad dns get
mullvad dns set default          # Mullvad-operated resolvers (default)
mullvad dns set default --block-ads --block-trackers --block-malware
mullvad dns set custom 1.1.1.1 9.9.9.9
```

Default is safe for most testing. Custom DNS may leak via system resolver behavior — avoid unless required.

## Split-tunneling

```bash
mullvad split-tunnel pid add <pid>     # exclude PID from tunnel
mullvad split-tunnel pid del <pid>
mullvad split-tunnel get               # show excluded PIDs
```

Use to keep a specific tool (e.g. an internal monitoring agent) on the host's normal egress while the rest of the system tunnels. Per-process, not per-app — must add PIDs after launch.

## Account lifecycle

```bash
mullvad account get                    # show account number + expiry + device name
mullvad account login <number>         # log in to a paid account
mullvad account logout                 # log out
mullvad account list-devices           # see all devices on the account (5-device limit)
mullvad account revoke-device <name>   # kick a device off
```

Account expiry check (used by `openhunt ip` preflight):

```bash
mullvad account get | grep -q '^Expires at:'
```

If the line is absent, no account is logged in — connect will fail.

## Settings export / import

```bash
mullvad export-settings /path/to/backup.json
mullvad import-settings /path/to/backup.json
```

Useful for reproducible test setups: snapshot relay + protocol + DNS + kill-switch config, restore on a fresh VM.

## Custom relay lists

```bash
mullvad custom-list new <name>
mullvad custom-list add <name> <relay-hostname>
mullvad relay set custom-list <name>
```

Pin a subset of relays — for instance, only residential-ASN relays in a target country.

## Troubleshooting

| Symptom | Probe | Likely fix |
|---|---|---|
| `mullvad: command not found` | `which mullvad` | Install: `https://mullvad.net/en/download/vpn/linux` |
| `daemon unreachable` | `systemctl status mullvad-daemon` | `sudo systemctl restart mullvad-daemon` |
| `account inactive` | `mullvad account get` | Top up at `mullvad.net` or `mullvad account login <number>` |
| Connect hangs | `mullvad status --debug` | Check daemon log: `journalctl -u mullvad-daemon -n 50` |
| Connected but target sees real IP | `ip route show`, `ip -6 route show` | IPv6 leak — disable IPv6 or set `mullvad lockdown-mode set on` |
| Relay choice doesn't honor country | `mullvad relay get` | Stale relay config — `mullvad relay set location <CC>` to reset |

## Daemon log

```bash
journalctl -u mullvad-daemon -n 100 --no-pager
journalctl -u mullvad-daemon -f                    # follow live
```

Useful when `mullvad connect --wait` returns error without context.
