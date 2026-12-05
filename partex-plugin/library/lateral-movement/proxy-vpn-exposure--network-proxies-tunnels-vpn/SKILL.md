---
name: network-proxies-tunnels-vpn
description: >
  Authorized internal testing workflow for exposed proxies, tunnels, and VPN
  services. Covers Squid/HTTP proxy and CONNECT behavior, SOCKS-like services,
  open-proxy validation, egress checks, proxy pivot hard gates, WPAD indicators,
  PPTP and IPsec/IKE VPN posture, safe evidence, and reporting boundaries.
  Triggers: Squid, HTTP proxy, CONNECT, open proxy, SOCKS, PPTP, VPN, proxy
  pivot, curl --proxy, proxychains, nmap proxy, egress check, SSRF link, WPAD.
version: 1.0.0
action_class: active_recon
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---
# Network Proxies, Tunnels, and VPN Exposure Testing

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

## Philosophy
Proxies and VPNs are control-plane services. A misconfigured proxy can expose internal reachability, leak egress paths, or become an unauthorized pivot; a weak VPN can expose remote-access posture or legacy crypto. Prove exposure with client-approved destinations, not by borrowing the client's network to scan the Internet.

Default posture:
1. **Authorized internal assessments only.** Confirm scope, testing window, source IP, allowed destinations, and credential rules.
2. **Classify before use.** Identify HTTP proxy, CONNECT tunnel, SOCKS, PAC/WPAD, IPsec/IKE, PPTP, SSL VPN, or normal web service.
3. **Validate open proxy safely.** Test only with an approved echo endpoint or client-owned target.
4. **Prove restrictions.** Document methods, CONNECT ports, destination ACLs, auth requirements, and logging headers with minimal requests.
5. **Gate all pivoting.** Any scan or tool traffic through a proxy, VPN, or tunnel requires explicit RoE naming endpoint, destination ranges, and rate limits.

---

## Phase 0 — Scope, Workspace, and Evidence Model
```bash
mkdir -p proxy-vpn/{raw,nmap,banners,http,connect,socks,vpn,wpad,egress,pivot-gates,evidence}
cat > proxy-vpn/evidence/scope.txt <<'EOF'
Engagement: <CLIENT>
Window/source: <YYYY-MM-DD HH:MM TZ> / <TESTER_IP_OR_VPN>
Authorized proxy/VPN targets: <HOSTS_PORTS_CIDRS>
Approved validation destinations: <CLIENT_ECHO_URL|CLIENT_HOSTS|NONE>
Credential rules: <none|provided proxy creds|provided VPN creds|password testing approved?>
Pivot authorization: <none|specific proxy and destination ranges/rates>
Out-of-scope: <third-party egress|Internet proxy abuse|DoS|bruteforce|credential capture|unauthorized pivot>
EOF
```
Evidence rules:
- Save raw Nmap, curl, openssl, ike-scan, proxy, and VPN posture outputs unchanged.
- Record command, timestamp, source interface/IP, proxy/VPN endpoint, destination tested, and tool version.
- Redact proxy credentials, VPN group secrets, PSKs, bearer tokens, cookies, and internal URLs with secrets.
- Use one benign proof: client-owned echo headers, one approved internal banner, or explicit deny response.
- If the proxy reaches sensitive internal systems, stop and write a pivot gate request before continuing.

---

## Phase 1 — Identify Proxy, Tunnel, or VPN Candidates
Common ports are hints, not proof.
```bash
# Focused version scan for proxy/VPN-like ports
nmap -sV -sC -n -Pn -p 80,443,8080,8081,3128,8000,8888,1080,1081,9050,1723,500,4500 \
  --version-light -oA proxy-vpn/nmap/proxy_vpn_candidates <TARGETS>

# UDP VPN discovery: IPsec/IKE and NAT-T
nmap -sU -sV -n -Pn -p 500,4500 --version-intensity 2 \
  --script ike-version -oA proxy-vpn/nmap/ike_udp <TARGETS>

# PPTP discovery: TCP control channel; GRE is not validated by TCP scan alone
nmap -sV -n -Pn -p 1723 --script pptp-version \
  -oA proxy-vpn/nmap/pptp_1723 <TARGETS>
```
Candidate signals:
- `http-proxy`, `Squid`, `Via:`, `X-Cache`, `Proxy-Authenticate`, or `407 Proxy Authentication Required`.
- CONNECT responses: `200 Connection established`, `403 Forbidden`, `405 Method Not Allowed`, `501 Not Implemented`.
- SOCKS response bytes or ports 1080/1081/9050; HTTP requests to SOCKS often fail with binary/no banner.
- IPsec/IKE: UDP/500 or 4500, ISAKMP/IKE output, Vendor IDs, transform proposal responses.
- PPTP: TCP/1723 and GRE protocol 47 exposure; legacy posture even when authentication is strong.
- WPAD/PAC: DNS `wpad.<domain>`, DHCP option 252, `/wpad.dat`, or PAC files pointing clients at internal proxies.

---

## Phase 2 — HTTP Proxy and Squid Fingerprinting
Use harmless HTTP requests first. A proxy can be present even when `/` looks like a normal web page.
```bash
PROXY=http://<PROXY_HOST>:<PORT>
APPROVED_URL=http://<CLIENT_ECHO_OR_TEST_HOST>/proxy-check

printf 'HEAD http://example.invalid/ HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n' \
  | nc -nv <PROXY_HOST> <PORT> | tee proxy-vpn/banners/<PROXY_HOST>_<PORT>_raw_head.txt

curl -sv --max-time 8 --proxy "$PROXY" "$APPROVED_URL" \
  -o /dev/null 2>&1 | tee proxy-vpn/http/<PROXY_HOST>_<PORT>_curl_proxy.txt

curl -sSI --max-time 8 --proxy "$PROXY" "$APPROVED_URL" \
  | tee proxy-vpn/http/<PROXY_HOST>_<PORT>_headers.txt
```
Record auth state, product/version confidence, proxy-added headers (`Via`, `X-Forwarded-For`, `Forwarded`, `X-Cache`, Squid templates), and destination ACL behavior for approved external/internal hosts.

---

## Phase 3 — Safe Open-Proxy Validation and Egress Checks
Open-proxy proof must use an approved echo URL or explicitly approved collector infrastructure.
```bash
PROXY=http://<PROXY_HOST>:<PORT>
ECHO=https://<CLIENT_APPROVED_ECHO>/headers

curl -sk --max-time 8 --proxy "$PROXY" "$ECHO" \
  | tee proxy-vpn/egress/<PROXY_HOST>_<PORT>_echo_body.txt

# Compare direct vs proxied source only against approved echo service
curl -sk --max-time 8 "$ECHO" | tee proxy-vpn/egress/direct_echo_body.txt
curl -sk --max-time 8 --proxy "$PROXY" "$ECHO" | tee proxy-vpn/egress/proxied_echo_body.txt

# If approved credentials are provided, avoid shell history where possible
read -r -s PROXY_PASS
curl -sk --max-time 8 --proxy "$PROXY" --proxy-user '<USER>':"$PROXY_PASS" "$ECHO" \
  | tee proxy-vpn/egress/<PROXY_HOST>_<PORT>_auth_echo_body.txt
unset PROXY_PASS
```
Finding thresholds:
- **Open proxy:** unauthenticated proxying to an approved destination succeeds from an unintended source.
- **Over-broad egress:** proxy allows destinations/ports outside documented business ACLs.
- **Identity leak:** proxy forwards client IPs, usernames, hostnames, or internal domains unexpectedly.
- **Weak auth:** Basic over plaintext, shared static credentials, no MFA on management, or default creds in provided config.

---

## Phase 4 — CONNECT Method and Port Restrictions
CONNECT checks can create tunnels to sensitive services. Use explicit allow/deny probes only to approved hosts and ports.
```bash
PROXY_HOST=<PROXY_HOST>
PORT=<PORT>
APPROVED_TLS_HOST=<CLIENT_APPROVED_TLS_HOST>
APPROVED_TLS_PORT=443

printf 'CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nProxy-Connection: close\r\n\r\n' \
  "$APPROVED_TLS_HOST" "$APPROVED_TLS_PORT" "$APPROVED_TLS_HOST" "$APPROVED_TLS_PORT" \
  | nc -nv "$PROXY_HOST" "$PORT" | tee proxy-vpn/connect/${PROXY_HOST}_${PORT}_connect_443.txt

openssl s_client -proxy "$PROXY_HOST:$PORT" -connect "$APPROVED_TLS_HOST:$APPROVED_TLS_PORT" \
  -servername "$APPROVED_TLS_HOST" </dev/null 2>&1 \
  | tee proxy-vpn/connect/${PROXY_HOST}_${PORT}_openssl_connect.txt
```
Interpretation:
- `200 Connection established` proves a tunnel; do not send arbitrary application traffic afterward unless approved.
- `407` means authentication required; test only with provided credentials.
- `403/405/501` may be safe posture or destination-specific ACL; include requested destination in evidence.
- CONNECT to `127.0.0.1`, metadata IPs, internal RFC1918 ranges, SMTP, or admin ports is a high-risk pivot test requiring explicit approval.

---

## Phase 5 — SOCKS, Proxychains, and Pivot Gate
SOCKS is a generic TCP pivot primitive. Treat validation as pivot testing even if unauthenticated.
```bash
SOCKS=socks5h://<SOCKS_HOST>:<PORT>
APPROVED_URL=http://<CLIENT_APPROVED_HOST>/

curl -sv --max-time 8 --proxy "$SOCKS" "$APPROVED_URL" \
  -o /dev/null 2>&1 | tee proxy-vpn/socks/<SOCKS_HOST>_<PORT>_curl_socks.txt

cat > proxy-vpn/socks/proxychains-approved.conf <<'EOF'
strict_chain
proxy_dns
tcp_read_time_out 8000
tcp_connect_time_out 5000
[ProxyList]
socks5 <SOCKS_HOST> <PORT>
EOF

proxychains4 -f proxy-vpn/socks/proxychains-approved.conf curl -sv --max-time 8 "$APPROVED_URL" \
  -o /dev/null 2>&1 | tee proxy-vpn/socks/<SOCKS_HOST>_<PORT>_proxychains_curl.txt
```
Pivot gate template:
```text
Observed: <proxy/vpn endpoint and behavior>
Proof captured: <artifact paths>
Requested pivot: <single host:port or CIDR and port list>
Tooling/rate: <curl|nc|nmap -sT -Pn -n -p... --max-rate ...>
Risk: traffic originates from/through client infrastructure
Data handling: capture headers/banners only; stop on auth prompts, secrets, or sensitive data
Approval: <name/time/ticket>
```
Hard boundaries:
- Do not run `proxychains nmap -p-`, masscan, vulnerability scanners, package managers, or browsers through the proxy without written pivot authorization.
- If nmap through a proxy is approved, use TCP connect (`-sT`), a tiny destination set, no NSE by default, and a rate limit.
- Prefer one approved host:port proof over range scanning. Document DNS behavior (`socks5h`/`proxy_dns`).
- After approval, prove internal reachability with one `curl`/`nc` host:port or a tiny `nmap -sT -Pn -n -p <APPROVED_PORTS>` run; report it as a proxy ACL issue unless a follow-on service vulnerability is separately validated.

---

## Phase 6 — WPAD and PAC Exposure
WPAD findings bridge proxy exposure, credential leakage, and MitM risk. This skill inventories posture; credential capture/relay requires separate authorization.
```bash
DOMAIN=<domain.local>
DNS=<DNS_SERVER>

dig @"$DNS" wpad."$DOMAIN" A +short | tee proxy-vpn/wpad/wpad_dns_a.txt
dig @"$DNS" wpad."$DOMAIN" CNAME +short | tee proxy-vpn/wpad/wpad_dns_cname.txt
curl -sk --max-time 8 http://wpad."$DOMAIN"/wpad.dat | tee proxy-vpn/wpad/wpad_dat.txt
# DHCP option 252 testing only from approved segments: dhclient -d -v <iface>
```
Review PAC files for proxy hosts/ports, fallback direct access, broad `isInNet()` internal routing, hardcoded credentials, internal hostnames, sensitive domains sent to untrusted proxies, and lack of HTTPS/integrity for PAC distribution.

---

## Phase 7 — VPN Posture: IPsec/IKE, PPTP, and Remote-Access Gateways
VPN testing splits into posture enumeration and authentication. Authentication, PSK cracking, XAuth brute force, and tunnel establishment require explicit approval and provided credentials.
```bash
# IPsec/IKE exposure and transform/vendor posture
sudo ike-scan -M <VPN_GATEWAY> | tee proxy-vpn/vpn/<VPN_GATEWAY>_ike_main_mode.txt
sudo ike-scan -M --showbackoff <VPN_GATEWAY> | tee proxy-vpn/vpn/<VPN_GATEWAY>_ike_backoff_vendor.txt
nmap -sU -sV -n -Pn -p 500,4500 --script ike-version \
  -oA proxy-vpn/vpn/<VPN_GATEWAY>_nmap_ike <VPN_GATEWAY>

# PPTP legacy exposure; GRE validation requires coordination
nmap -sV -n -Pn -p 1723 --script pptp-version \
  -oA proxy-vpn/vpn/<VPN_GATEWAY>_pptp <VPN_GATEWAY>
```
Posture checklist:
- IPsec/IKE version, main vs aggressive mode, Vendor IDs, NAT-T on 4500/udp, weak transforms (DES/3DES, MD5/SHA1-only, DH group 1/2/5).
- Aggressive mode with PSK can expose a crackable handshake when group ID is known; capture/cracking is credential attack requiring approval.
- PPTP is legacy and commonly weak due to MS-CHAPv2/MPPE design and GRE dependency; report exposure if policy forbids it.
- SSL VPN portals often look like web apps; route UI testing to `web-methodology` or product-specific skills.
- A successful VPN login is a gate: do not enumerate routes, DNS, or services until post-login testing is approved.

---

## Phase 8 — Reporting and Handoff
Create one row per exposure or posture finding, not one row per command.
```bash
cat > proxy-vpn/evidence/proxy-vpn-findings.csv <<'EOF'
host,port,proto,type,auth,condition,evidence,impact,next_step,status
<HOST>,3128,tcp,Squid HTTP proxy,none,Approved echo reached through proxy,proxy-vpn/egress/<file>,Unauthenticated proxy egress,Confirm ACL intent and restrict source/destination,finding
<HOST>,500/udp,IPsec/IKE,VPN,n/a,IKE main mode exposes weak DH group,proxy-vpn/vpn/<file>,Legacy crypto posture,Review VPN config; no auth testing without approval,finding
EOF
find proxy-vpn -type f \( -name '*.txt' -o -name '*.nmap' -o -name '*.xml' -o -name '*.csv' \) \
  ! -path '*/creds/*' -print | sort > proxy-vpn/evidence/artifact-index.txt
```
Finding quality bar:
- Include exact tested destination for every proxy/CONNECT/egress claim.
- Separate **reachable proxy**, **open proxy**, **over-broad CONNECT**, **internal pivot path**, and **VPN weak posture**.
- Do not claim Internet abuse potential unless RoE allowed a safe egress proof and evidence shows it.

---

## MITRE ATT&CK Mapping

| Technique | ATT&CK ID |
|-----------|-----------|
| Network Service Discovery | T1046 |
| Proxy: External Proxy | T1090.002 |
| Proxy: Multi-hop Proxy | T1090.003 |
| Protocol Tunneling | T1572 |
| Valid Accounts | T1078 |
| Active Scanning: Vulnerability Scanning | T1595.002 |

---

## Pitfalls

1. **Using someone else's proxy as your Internet hop.** Even one unrelated website request can create unauthorized third-party traffic from client infrastructure.
2. **Calling any 3128/8080 service Squid.** Validate with proxy semantics, headers, and error pages.
3. **Testing CONNECT to sensitive targets.** Metadata IPs, localhost, SMTP, databases, and admin ports are pivot tests.
4. **Editing global proxychains config.** Use engagement-local config so later commands do not route through the client proxy accidentally.
5. **Running SYN/UDP scans through SOCKS/HTTP proxies.** Most proxy pivots support TCP connect only; nmap results can mislead.
6. **Confusing VPN exposure with permission to log in.** VPN authentication, tunnel setup, PSK cracking, and route enumeration require explicit approval.
7. **Overlooking DNS behavior.** Client-side vs proxy-side DNS changes what is reachable and may leak internal names.
8. **Reporting open proxy without controlled egress proof.** A 407, 403, or error template is not an open proxy.
9. **Treating WPAD as only DNS.** PAC content, DHCP option 252, fallback direct behavior, and distribution integrity matter.

---

## OPSEC Notes

- **Noise:** Proxy tests create access-log entries with source IP, full URLs, CONNECT destinations, usernames, user agents, and denial reasons.
- **Attribution:** Successful proxy traffic appears to originate from the proxy/VPN gateway; avoid destinations not named in scope.
- **Credentials:** Proxy-Authorization, NTLM, VPN PSKs, XAuth passwords, and PAC files may contain secrets; mask them.
- **Rate:** Tunnels amplify scanning risk. Use one-host proofs and low-rate approved TCP-connect scans only after a pivot gate.
- **Data minimization:** Stop if proxied access reveals admin panels, mail, cloud metadata, dashboards, or customer data.
- **Tool hygiene:** Clear `http_proxy`, `https_proxy`, `all_proxy`, and proxychains settings after testing.

---

## Detection Note (Blue Team)

Defenders see this workflow in proxy and VPN logs: unauthenticated HTTP proxy attempts, `curl` user agents, `CONNECT host:port` probes, 407/403 bursts, full absolute URLs, PAC/WPAD retrievals, and SOCKS connections to unusual internal hosts. VPN posture checks appear as IKE_SA_INIT or Main Mode probes on UDP/500 and UDP/4500, `ike-scan` transform proposals, vendor-ID/backoff fingerprinting, and PPTP control-channel probes on TCP/1723. High-fidelity detections correlate a new source testing proxy ports, then issuing CONNECT or proxied requests to internal destinations, or an external tester enumerating IKE transforms without completing authentication. Useful telemetry includes Squid/Blue Coat/Zscaler/proxy logs, firewall egress logs, DNS logs for WPAD, DHCP option 252 changes, VPN gateway IKE logs, NetFlow, Zeek, and SIEM rules for proxy traffic to RFC1918, link-local, localhost, SMTP, database, and management ports.
