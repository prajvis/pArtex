---
name: recon-active-network
description: >
  Active network reconnaissance: host discovery, port scanning, service
  fingerprinting, banner grabbing, and OS detection. Use at the start of
  any engagement to map live hosts and open attack surface.
  Triggers: port scan, nmap, masscan, rustscan, naabu, service fingerprinting,
  network enumeration, host discovery, banner grabbing, internal recon,
  passive sniffing, LLMNR analyze mode, SCTP scan, IPv6 scan.
version: 1.1.0
action_class: passive
gate_required: none
maturity_level: practical_v1
review_status: peer_reviewed
---

# Active Network Reconnaissance

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

## Philosophy
The goal is *surgical precision, not noise*. A real operator knows:
- Default Nmap (top 1000 ports) will miss services — always full-scan in pentests
- UDP is invisible to most scanners — never skip it on key targets
- Version banners lie — always cross-validate with behavior (NSE scripts, manual probes)
- Scanning through a pivot breaks most scan types — switch to TCP connect + proxychains
- Every scan leaves logs — match your aggression to your OPSEC requirements

---

## Before You Scan

Discipline check before any active packet leaves your interface:
- Is the target in the engagement scope/RoE?
- Is the testing window valid (date + time-of-day clauses)?
- Is your source IP / VPN / interface the one the client expects?

This is operator hygiene, not enforcement (Policy Gateway comes later in the agent build).

---

## Phase 0 — Passive Sniffing & Layer-2 Awareness (Internal Only)

On internal segments, listen before you talk. 10–15 minutes of passive capture often reveals more than an aggressive sweep — and zero packets attributable to you.

### Passive packet capture
```bash
# Watch the wire for hostnames, services, broadcast/multicast chatter
sudo tcpdump -i eth0 -nn -e not arp and not stp -c 500
sudo tcpdump -i eth0 -nn 'port 137 or port 138 or port 5353 or port 5355'  # NetBIOS / mDNS / LLMNR
```

### Bettercap passive discovery
```bash
sudo bettercap -iface eth0
# in the bettercap shell:
> net.recon on
> net.show
```

### LLMNR / NBT-NS / mDNS analyze mode (NO poisoning)
Confirm the protocols are even chatty before deciding to poison later. Analyze mode never replies to anything.
```bash
sudo responder -I eth0 -A     # -A = analyze only, never respond
```

### ARP table snapshot (post-passive)
```bash
arp -a               # what your stack has already learned passively
ip neigh show        # same idea, modern syntax
```

### Reveal internal IPs from external surface
Before you touch the internal network from outside, mine the external surface for leaked internals:
```bash
# HTTP response headers can leak X-Forwarded-For / Via / Server private IPs
curl -sI https://<external_target>/ | grep -iE 'x-|via|server'

# SMTP banners and Received: chains often contain internal hostnames
swaks --to test@<target_domain> --server <mx_host> --quit-after RCPT
```

---

## Phase 1 — Fast Host Discovery (External)

### ICMP (fastest, most filtered)
```bash
fping -g 10.10.10.0/24 --alive 2>/dev/null
nmap -PE -PM -PP -sn -n 10.10.10.0/24 -oA host_discovery
```

### TCP Host Discovery with masscan (fastest for large ranges)
```bash
# Top 20 TCP ports across a /24 — finishes in <1 minute
masscan -p20,21-23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080 \
  10.10.10.0/24 --rate=1000 -oL masscan_hosts.txt

# Web services only
masscan -p80,443,8000-8100,8443 10.10.10.0/24 --rate=5000
```

### Internal — ARP Discovery (most reliable on LAN)
```bash
nmap -sn 10.10.10.0/24         # ARP requests — fastest on local segment
netdiscover -r 10.10.10.0/24   # Passive + active ARP
arp-scan -l                    # Local segment only
```

### Wake-on-LAN (wake hosts that may be powered off in scope)
```bash
# bettercap: broadcasts magic packet to entire L2 (omit MAC) or specific host
sudo bettercap -iface eth0
> wol.eth                              # entire broadcast domain
> wol.eth aa:bb:cc:dd:ee:ff            # specific MAC
# wakeonlan / etherwake one-liners
wakeonlan aa:bb:cc:dd:ee:ff
sudo etherwake aa:bb:cc:dd:ee:ff
```

### IPv6 Host Discovery (often forgotten — half the surface on dual-stack networks)
```bash
# All-nodes multicast ping — every IPv6 host on the segment replies
ping6 -c 2 -I eth0 ff02::1
# Stack and link-local discovery
nmap -6 --script=targets-ipv6-multicast-* -e eth0
# Then scan discovered link-local hosts
nmap -6 -sn fe80::/64 -e eth0
```

### SCTP Host Discovery (telco / SS7 / signalling environments)
```bash
nmap -sY -p 80 10.10.10.0/24    # SCTP INIT scan, fast host probe
nmap -sZ -p 80 10.10.10.0/24    # SCTP COOKIE-ECHO scan
```

### HTTP-Only Discovery (when web is the only thing in scope)
```bash
# Faster than full TCP — only checks common HTTP ports across a /24
masscan -p80,443,8000-8100,8443,8888 10.10.10.0/24 --rate=5000 -oL http_hosts.txt
# Convert masscan output → naabu/httpx pipeline
awk '$1=="open"{print $4}' http_hosts.txt | httpx -silent
```

---

## Phase 2 — Port Scanning

### Quick Scan (Top 1000, good for triage)
```bash
nmap -sV -sC -O -T4 -n -Pn -oA fastscan <TARGET>
```

### Full TCP Port Scan (mandatory on pentests — never skip)
```bash
# Fast but thorough
nmap -sV -sC -O -T4 -n -Pn -p- -oA fulltcp <TARGET>

# Slower, avoids IDS detection artifacts from T4
nmap -sV -sC -O -p- -n -Pn -oA fullscan_slow <TARGET>

# masscan first → nmap targeted (fastest methodology)
masscan -p1-65535 <TARGET> --rate=10000 -oL masscan_full.txt
# Parse masscan output → feed open ports to nmap for service scan
ports=$(grep "open" masscan_full.txt | awk '{print $3}' | tr '\n' ',' | sed 's/,$//')
nmap -sV -sC -p "$ports" -n -Pn -oA targeted_nmap <TARGET>
```

### UDP Scan (slow but critical — DNS, SNMP, NFS, TFTP hide here)
```bash
# Fast top-100 UDP
nmap -sU -sV --version-intensity 0 -n -F -T4 -oA udp_fast <TARGET>

# Top 1000 UDP with scripts
nmap -sU -sV -sC -n -F -T4 -oA udp_full <TARGET>

# For /24 range — udp-proto-scanner is faster
./udp-proto-scanner.pl 10.10.10.0/24
```

### Faster Alternatives (rustscan, naabu)
```bash
# rustscan: rust port scanner, dumps open ports straight into nmap
rustscan -a <TARGET> --ulimit 5000 -- -sV -sC -oA rs_targeted

# naabu (ProjectDiscovery) — pairs naturally with httpx/nuclei pipeline
naabu -host <TARGET> -p - -rate 5000 -o naabu.txt
naabu -list hosts.txt -top-ports 1000 -nmap-cli 'nmap -sV -sC -oA naabu_nmap'
```

### Bash-only TCP Scan (no nmap available, e.g. compromised host pivot)
```bash
# /dev/tcp/ pseudo-device — works in any bash with /dev/tcp support
for p in 21 22 23 25 80 110 139 143 443 445 3306 3389 5985 8080 8443; do
  (timeout 1 bash -c "echo > /dev/tcp/<TARGET>/$p" 2>/dev/null) && echo "$p open"
done

# PowerShell equivalent on Windows pivots
1..1024 | % { $t = New-Object Net.Sockets.TcpClient; \
  $r = $t.BeginConnect("<TARGET>", $_, $null, $null); \
  if ($r.AsyncWaitHandle.WaitOne(200)) { "$_ open" }; $t.Close() }
```

### Working with Scan Output (`-oA` artifacts)
```bash
# Live hosts from a -oA fulltcp run
grep -E 'Status: Up' fulltcp.gnmap | awk '{print $2}' > live_hosts.txt

# All open ports, host:port lines, ready to feed to next tool
grep -E 'Ports:.+open' fulltcp.gnmap | awk -F: '{print $1}' \
  | awk '{print $2}' > hosts_with_open_ports.txt

# Per-host port summary as CSV
nmap --script=banner -iL live_hosts.txt -oG - | grep -v '^#' \
  | awk '/Ports:/ {print $2","$0}' > scan_summary.csv

# Diff two scans (find newly-opened ports between scans)
diff <(sort scan1.gnmap) <(sort scan2.gnmap)
```

---

## Phase 3 — Service Fingerprinting & Banner Grabbing

### Nmap Version + Default Scripts (essential combo)
```bash
nmap -sV -sC -p <PORTS> -n -Pn -oA service_enum <TARGET>
```

### Manual Banner Grabbing (when Nmap version is wrong/uncertain)
```bash
# Raw banner grab
nc -nv <TARGET> <PORT>
# SSL service banner
openssl s_client -connect <TARGET>:443 </dev/null 2>/dev/null | head -20
# HTTP banner
curl -s -I http://<TARGET>/ | head -10
# SSH banner
ssh -o "StrictHostKeyChecking no" <TARGET> 2>&1 | head -5
```

### Key NSE Scripts for Fingerprinting
```bash
# FTP — check anonymous login and bounce
nmap --script=ftp-anon,ftp-bounce -p21 <TARGET>

# SMB — version + shares + vuln check
nmap --script=smb-os-discovery,smb-security-mode,smb2-security-mode,smb-enum-shares -p445 <TARGET>

# HTTP — full web fingerprint
nmap --script=http-title,http-server-header,http-methods,http-auth-finder -p80,443,8080 <TARGET>

# SMTP — user enumeration via VRFY/EXPN
nmap --script=smtp-enum-users,smtp-commands -p25,465,587 <TARGET>

# SNMP — community string brute force
nmap --script=snmp-brute,snmp-info -sU -p161 <TARGET>

# MySQL/MSSQL enumeration
nmap --script=mysql-info,ms-sql-info -p3306,1433 <TARGET>
```

### OS Detection
```bash
nmap -O --osscan-guess -n -Pn <TARGET>
# If results are ambiguous: need at least 1 open + 1 closed port for accuracy
nmap -O --osscan-guess --osscan-limit -n -Pn <TARGET>
```

---

## Phase 4 — Scanning Through Pivots

### ProxyChains + Metasploit SOCKS Proxy
```bash
# Step 1: In msfconsole (after routing through session)
use auxiliary/server/socks4a
set SRVPORT 1080
exploit -j

# Step 2: Edit /etc/proxychains.conf
# socks4  127.0.0.1 1080

# Step 3: Nmap through proxy — MUST use -sT and -Pn (SYN scan doesn't work through SOCKS)
proxychains nmap -Pn -sT -sV -p 22,80,445,3389 <INTERNAL_TARGET>
```

### Cobalt Strike (one-liner aside)
> If you have Cobalt Strike: `portscan <range> <ports> <discovery_type>` from the beacon, then `socks <port>` to expose a SOCKS4a listener and `proxychains nmap -Pn -sT` from the team server. Same logical flow as ProxyChains+MSF, different tool.

---

## Phase 5 — IDS/Firewall Evasion

### Timing & Rate Control
```bash
# Paranoid (slow, stealthy)
nmap -T0 -sS <TARGET>

# Polite (avoid flooding services)
nmap -T2 -sS <TARGET>

# Throttle rate explicitly
nmap --max-rate 10 --scan-delay 1s <TARGET>
```

### Packet Fragmentation + Decoys
```bash
# Fragment packets (breaks IDS pattern matching)
nmap -f -sS <TARGET>

# Decoys — add fake source IPs (your real IP hidden among decoys)
nmap -D RND:10 <TARGET>
nmap -D 1.2.3.4,5.6.7.8,ME <TARGET>

# Spoof source port (exploit firewall rules that allow port 53/80)
nmap --source-port 53 <TARGET>
nmap -g 80 <TARGET>

# MAC spoofing (LAN only)
nmap --spoof-mac Apple <TARGET>
```

---

## MITRE ATT&CK Mapping

| Technique | ATT&CK ID |
|-----------|-----------|
| Network Service Discovery | T1046 |
| Remote System Discovery | T1018 |
| OS Fingerprinting | T1082 |
| Active Scanning: Port Scanning | T1595.001 |
| Active Scanning: Vulnerability Scanning | T1595.002 |

---

## Pitfalls

1. **Default top-1000 scan misses critical services.** Always do `-p-` on targeted hosts. SSH on 2222, RDP on 3388, Jenkins on 8080 — all missed by default.

2. **UDP `open|filtered` is NOT a dead end.** Probe manually: `snmpwalk -v1 -c public <TARGET>`, `dig @<TARGET> version.bind CHAOS TXT`, `tftp <TARGET>`.

3. **`-sV` can crash fragile services.** SCADA, custom daemons, legacy hardware. Scope this with the client. Run `-sV` on specific ports only when needed.

4. **Banners lie.** Admins patch software but don't update banners. Cross-validate version with behavior via NSE scripts or manual CVE PoC testing.

5. **Pivot scanning: `-sS` doesn't work through SOCKS.** Must use `-sT -Pn`. ProxyChains cannot forward raw/crafted packets.

6. **masscan accuracy is lower than nmap.** masscan for speed/host discovery, nmap for accuracy and service ID. Always follow up masscan results with targeted nmap.

7. **High thread counts kill Metasploit sessions.** Set THREADS to 5-10 (not default 24) when using MSF auxiliary scanners through an active session.

8. **Dual-stack networks hide half the surface in IPv6.** If the target has any AAAA records or your interface has an IPv6 address, repeat host discovery with `nmap -6 ...` and link-local `ff02::1` ping. SCTP (`-sY`) is similar — invisible to default scans, common in telco/SS7.

9. **Scanning from a compromised pivot host with no nmap?** `/dev/tcp/HOST/PORT` works in bash; PowerShell `Net.Sockets.TcpClient` works on Windows boxes. Don't drop nmap binaries to disk on a target — leaves obvious artifacts.

---

## OPSEC Notes

- **Artifacts left:** SYN scans appear as half-open connections in firewall logs. `-sT` creates full TCP handshake entries. `-sV` sends recognizable banner-grabbing probe strings.
- **Noise level:** masscan at default rates is extremely loud and trivially detected. Lower `--rate` to <100 for stealth operations. Nmap T4/T5 will trigger most IDS signatures.
- **Defender visibility:** Blue team sees port sweep patterns, half-open connections, NSE probe strings in service logs. Source IP is logged unless decoys/spoofing are used.
- **Low-noise alternative:** Start with passive recon (Shodan, Censys, crt.sh, DNS records) before any active scanning to minimize footprint.

---

## Detection Note (Blue Team)

What a defender with proper tooling sees:
- Firewall logs: bursts of SYN packets to sequential/varied ports from single source
- IDS (Snort/Suricata): signatures `ET SCAN Nmap Scripting Engine`, `ET SCAN Masscan`
- SIEM: >20 unique port connections from one IP within 60s = sweep signature
- NetFlow: high fan-out from single source IP = discovery pattern
