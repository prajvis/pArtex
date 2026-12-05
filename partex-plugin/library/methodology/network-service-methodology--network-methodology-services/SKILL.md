---
name: network-methodology-services
description: >
  Master network service pentesting methodology for authorized internal
  assessments. Entry point after host/port discovery: parse scan outputs, validate
  banners and versions, choose safe NSE/manual probes, route ports to specialized
  network skills, prove exposure without credential abuse, and gate high-risk
  actions before exploitation.
  Triggers: network service pentest, service enumeration methodology, nmap output
  triage, ports to workflows, banner validation, NSE default scripts, safe service
  testing, internal network services, port-to-skill routing.
version: 1.0.0
action_class: active_recon
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---
# Network Service Testing Methodology

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

## Philosophy
Service testing is a routing and evidence problem. Port scans tell you where to look; they do not prove what the service is, whether it is vulnerable, or whether you are authorized to authenticate, brute-force, exploit, or modify state.

Default posture:
1. **Authorized internal assessments only.** Confirm scope, testing window, source IP/VPN, and credential rules before touching services.
2. **Parse before probing.** Normalize scan output into host:port:proto:service:version, then choose service-specific workflows.
3. **Validate banners.** Banners and Nmap guesses lie; cross-check with protocol behavior, TLS certificates, default scripts, and one manual probe.
4. **Non-destructive proof first.** Prefer read-only enumeration, unauthenticated exposure checks, and one approved credential proof over spraying or exploitation.
5. **Route to depth.** This skill owns triage, safe validation, and boundaries. Deep testing lives in sibling `network-*`, `ad-*`, and `web-*` skills.

---

## Phase 0 — Scope, Workspace, and Evidence Model
```bash
mkdir -p svc-enum/{raw,nmap,parsed,banners,tls,web,creds,routing,evidence}
cat > svc-enum/evidence/scope.txt <<'EOF'
Engagement: <CLIENT>
Window/source: <YYYY-MM-DD HH:MM TZ> / <VPN_IP_OR_JUMPBOX>
Authorized targets: <CIDR/FQDN/IP_LIST>
Allowed credentials: <none|provided user(s)|password testing approved?>
Out-of-scope: <DoS|bruteforce|exploit|writes|relay|phishing|pivoting|other>
EOF
```
Evidence rules:
- Save raw scan artifacts unchanged (`.nmap`, `.gnmap`, `.xml`, masscan output, screenshots where needed).
- Record command, UTC/local timestamp, source host/interface, target, and tool version for each evidence item.
- Redact passwords, hashes, API keys, mail contents, database rows, private files, and personal data.
- For exposure findings, capture the smallest proof: version line, directory listing, one benign record count, or sanitized object name.
- Never turn a discovered credential into broad login attempts unless password testing is explicitly in scope.

---

## Phase 1 — Ingest and Normalize Scan Outputs
Start from `recon-active-network` outputs. If the only input is a pasted Nmap report, preserve it first, then derive machine-readable tables.
```bash
cp <SCAN>.nmap svc-enum/raw/ 2>/dev/null || true
cp <SCAN>.gnmap svc-enum/raw/ 2>/dev/null || true
cp <SCAN>.xml svc-enum/raw/ 2>/dev/null || true

# Human-readable open services from grepable Nmap
awk '/Ports:/{host=$2; split($0,a,"Ports: "); n=split(a[2],p,",");
  for(i=1;i<=n;i++){gsub(/^ +| +$/,"",p[i]); split(p[i],f,"/");
  if(f[2]=="open") print host","f[1]","f[3]","f[5]","f[7]" " f[8]" " f[9]}}' \
  svc-enum/raw/*.gnmap | sort -u > svc-enum/parsed/open-services.csv

# XML path when available: host,port,proto,service,product,version,extra
python3 - <<'PY'
import glob, xml.etree.ElementTree as ET, csv
rows=[]
for path in glob.glob('svc-enum/raw/*.xml'):
    root=ET.parse(path).getroot()
    for h in root.findall('host'):
        addr=(h.find('address') or {}).get('addr') if h.find('address') is not None else ''
        for p in h.findall('.//port'):
            st=p.find('state')
            if st is None or st.get('state')!='open': continue
            s=p.find('service')
            rows.append([addr,p.get('portid'),p.get('protocol'),
              s.get('name','') if s is not None else '', s.get('product','') if s is not None else '',
              s.get('version','') if s is not None else '', s.get('extrainfo','') if s is not None else ''])
with open('svc-enum/parsed/open-services-xml.csv','w',newline='') as f:
    csv.writer(f).writerows([['host','port','proto','service','product','version','extra'],*rows])
PY
```
Triage columns to add in notes: **confidence**, **auth required?**, **data exposure?**, **default credential risk?**, **specialist skill**, **stop/gate needed?**

---

## Phase 2 — Re-Scan Targeted Services Safely
Use a narrow service scan to confirm open ports and script output. Do not launch every NSE script family across every host.
```bash
# Confirm top candidates with version + default scripts only
nmap -sV -sC -n -Pn -p <PORTS> --version-light \
  -oA svc-enum/nmap/targeted_default <TARGET>

# If version is unclear, increase intensity on only that host:port
nmap -sV --version-all -n -Pn -p <PORT> \
  -oA svc-enum/nmap/version_all_<TARGET>_<PORT> <TARGET>

# UDP: validate likely services with service-specific probes, not blind full-script sweeps
nmap -sU -sV -n -Pn -p 53,69,111,123,161,500,623,1434,1900,5353 \
  --version-intensity 2 -oA svc-enum/nmap/udp_targeted <TARGET>
```
NSE discipline:
- `-sC` runs default safe/common scripts; still review output before reporting.
- Prefer named scripts by service: `--script smb2-security-mode`, not `--script smb-*` on production.
- Avoid `brute`, `dos`, `exploit`, `fuzzer`, and intrusive categories unless RoE explicitly permits them.
- When scripts require credentials, store arguments in a protected file or prompt workflow, not shell history.

---

## Phase 3 — Banner and Version Validation
Validate service identity with at least two independent signals before mapping to CVEs.
```bash
# Raw TCP banner; send minimal protocol input only when needed
nc -nv <TARGET> <PORT> | tee svc-enum/banners/<TARGET>_<PORT>_nc.txt
printf '\r\n' | nc -nv <TARGET> <PORT> | tee svc-enum/banners/<TARGET>_<PORT>_crlf.txt

# TLS-wrapped services: certificate names often reveal products, hostnames, and internal domains
openssl s_client -connect <TARGET>:<PORT> -servername <FQDN> -showcerts </dev/null 2>/dev/null \
  | tee svc-enum/tls/<TARGET>_<PORT>_s_client.txt
openssl s_client -connect <TARGET>:<PORT> </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName \
  | tee svc-enum/tls/<TARGET>_<PORT>_cert.txt

# HTTP-like services on odd ports
curl -skI --max-time 5 https://<TARGET>:<PORT>/ | tee svc-enum/web/<TARGET>_<PORT>_https_headers.txt
curl -sI  --max-time 5 http://<TARGET>:<PORT>/  | tee svc-enum/web/<TARGET>_<PORT>_http_headers.txt
```
Version validation checklist:
- Compare Nmap product/version, banner, protocol response, TLS cert, HTTP headers/title, and application landing page.
- If backported Linux packages are likely, report distro package evidence instead of raw upstream CVE assumptions.
- For appliances and embedded devices, model/firmware matters more than daemon banner.
- If the version is unknown but behavior exposes data or auth weakness, report the weakness without forcing a CVE.

---

## Phase 3.5 — Unknown Service Identification Protocol

When a port returns `tcpwrapped`, `unknown`, or an unrecognized banner, do NOT skip it — unknown services on non-standard ports are where the easy wins hide. Work through this identification sequence:

1. **Raw banner grab** — connect and read whatever the service sends unprompted:
   ```bash
   nc -nv <TARGET> <PORT> -w 5 | tee svc-enum/banners/<TARGET>_<PORT>_raw.txt
   # Some services only speak after you send something:
   printf '\r\n' | nc -nv <TARGET> <PORT> -w 5 | tee svc-enum/banners/<TARGET>_<PORT>_crlf.txt
   printf 'HELP\r\n' | nc -nv <TARGET> <PORT> -w 5
   ```

2. **TLS probe** — many services on non-standard ports are TLS-wrapped:
   ```bash
   openssl s_client -connect <TARGET>:<PORT> </dev/null 2>/dev/null \
     | openssl x509 -noout -subject -issuer -ext subjectAltName 2>/dev/null
   # If TLS succeeds, the certificate subject/SAN often reveals the product
   # Then try HTTPS:
   curl -sk --max-time 5 https://<TARGET>:<PORT>/ -D- | head -50
   ```

3. **HTTP probe (both schemes)** — the majority of unknown services on high ports are web UIs:
   ```bash
   curl -sI --max-time 5 http://<TARGET>:<PORT>/  | tee svc-enum/web/<TARGET>_<PORT>_http.txt
   curl -skI --max-time 5 https://<TARGET>:<PORT>/ | tee svc-enum/web/<TARGET>_<PORT>_https.txt
   # Look for: Server header, X-Powered-By, redirect Location, HTML title, favicon
   ```

4. **Protocol-specific handshakes** — if none of the above yielded results, try common binary protocols:
   ```bash
   # SSH-like:
   echo | nc -nv <TARGET> <PORT> -w 3 2>&1 | grep -i 'SSH\|OpenSSH\|dropbear'
   # MySQL-like (greeting packet):
   nc -nv <TARGET> <PORT> -w 3 2>&1 | xxd | head -5
   # Redis-like:
   printf 'PING\r\n' | nc -nv <TARGET> <PORT> -w 3
   # RTSP:
   printf 'OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n' | nc -nv <TARGET> <PORT> -w 3
   ```

5. **Nmap version-all + unusual-port scripts**:
   ```bash
   nmap -sV --version-all -sC -n -Pn -p <PORT> <TARGET> -oA svc-enum/nmap/unknown_<TARGET>_<PORT>
   ```

6. **Fingerprint via response behavior** — if still unknown:
   - Binary response → likely a native protocol (database, message queue, custom app)
   - JSON/XML response → API endpoint, monitoring agent, or management interface
   - HTML with login form → admin panel / web UI (proceed to default credential check)
   - Connection refused after initial accept → wrapper/firewall/port knocking
   - Immediate disconnect → tarpit, honeypot, or misconfigured service

Record what you tried and what you observed. An unidentified service is still a finding if it shouldn't be exposed.

**Service identified with product+version?** Dispatch a background lane to `library/methodology/component-deep-dive--component-source-audit` for source acquisition, vulnerability research (known CVE or 0day), and stend verification. This applies to any identifiable component: web libraries, middleware, IoT firmware, protocol implementations, CMS plugins.

**Extend with your own knowledge**: use your understanding of common port assignments, protocol signatures, and service behaviors to identify the service. Search the web for `<PORT> <banner snippet>` when the banner is unfamiliar.

---

## Phase 4 — Ports-to-Workflow Routing
Route by confirmed service and business context, not just port number. Non-standard ports are common.

| Signal observed | Load this skill |
|---|---|
| SMB/NetBIOS 139/445, Samba, null/guest, shares, signing, RID/users | `network-smb-enum-shares` |
| FTP/SFTP/TFTP/rsync/NFS, anonymous read, exports, modules, file transfer | `network-ftp-tftp-rsync-nfs` |
| SSH/WinRM/RDP/VNC, remote admin login surface, NLA/TLS/session proof | `network-ssh-winrm-rdp-vnc` |
| DNS/SNMP/LDAP as services, AXFR, community strings, anonymous LDAP | `network-dns-snmp-ldap-basics` |
| SMTP/POP3/IMAP, STARTTLS, relay check, VRFY/EXPN, mailbox proof | `network-mail-services` |
| MSSQL/MySQL/PostgreSQL/Oracle/H2/HSQLDB service exposure | `network-databases-sql` |
| Redis/MongoDB/CouchDB/Elasticsearch/Memcached/InfluxDB/cache exposure | `network-datastores-nosql-cache` |
| Squid/HTTP proxy/SOCKS/VPN/PPTP/open proxy/tunnel validation | `network-proxies-tunnels-vpn` |
| MQTT/RabbitMQ/IBM MQ/Erlang EPMD/OPC UA/industrial or IoT middleware | `network-message-queue-iot-industrial` |
| Jenkins/Git/SVN/Artifactory/Grafana/Kibana/Splunk/Hadoop/admin console | `network-devops-admin-consoles` |
| AJP, distcc, X11, R-services, printer/appliance oddities | `network-misc-high-risk-services` |
| IPMI/BMC 623 UDP, iLO/iDRAC/ASUS ASMB web on 443/80/17988 | `Phase 4.1 — IPMI and BMC/iLO/iDRAC` (below) |
| Printers: JetDirect 9100, IPP 631, SNMP on printers, PJL | `Phase 4.2 — Printers and embedded devices` (below) |
| UPS/PDU: APC 161/443, Eaton, CyberPower management interfaces | `Phase 4.2 — Printers and embedded devices` (below) |
| ICS/SCADA: Modbus 502, BACnet 47808, DNP3 20000, S7comm 102, EtherNet/IP 44818, OPC-UA 4840 | `Phase 4.3 — ICS/SCADA protocols` (below) |
| Unknown service / tcpwrapped / unrecognized banner | `Phase 3.5 — Unknown Service Identification Protocol` (above) |
| Web application behavior, APIs, auth flows, CMS, web vulnerabilities | `web-methodology` |
| Domain Controllers, Kerberos/LDAP/SMB AD object enumeration | `ad-methodology-enum` |
| Only host discovery / broad port discovery is incomplete | `recon-active-network` |

Quick triage: count repeated ports and pull likely HTTP consoles from `open-services*.csv` before loading service-specific skills.

---

## Phase 4.1 — IPMI and Out-of-Band Management (BMC/iLO/iDRAC)

IPMI and BMC interfaces are the highest-value targets on an internal network — they provide pre-OS, out-of-band access to servers, often with default credentials and known protocol weaknesses.

- **Signal**: UDP 623 (IPMI/RMCP), TCP 443/80/17988 (iLO/iDRAC/ASUS ASMB web UI), TCP 5900 (iDRAC virtual console), TCP 22 (BMC SSH)
- **Hypothesis**: BMC interfaces are frequently deployed with default credentials and rarely patched; IPMI cipher 0 allows authentication bypass; RAKP protocol leaks password hashes
- **Mandatory checks**:
  1. **IPMI version and cipher 0**: `nmap -sU -p 623 --script ipmi-version,ipmi-cipher-zero <TARGET>` — cipher 0 means auth bypass, any user can execute commands
  2. **RAKP hash dump**: `ipmitool -I lanplus -H <TARGET> -U '' -P '' user list` to enumerate users; use `metasploit auxiliary/scanner/ipmi/ipmi_dumphashes` to extract HMAC-SHA1 password hashes offline-crackable with hashcat mode 7300
  3. **Default credentials**: check known defaults for the BMC vendor (HP iLO: `Administrator/random 8-char on label but often left as factory`; Dell iDRAC: `root/calvin`; Supermicro: `ADMIN/ADMIN`; ASUS ASMB: `admin/admin`; Lenovo IMM: `USERID/PASSW0RD`). Verify against:
     - https://default-password.info/
     - https://cirt.net/passwords/
     - https://www.passwordsdatabase.com/
     - https://github.com/ihebski/DefaultCreds-cheat-sheet
     - Your own knowledge of BMC default credentials
  4. **Web UI access**: curl/browse the HTTPS management interface for version info, hostname, server model → this reveals the physical server inventory
  5. **SOL (Serial over LAN)**: if authenticated, `ipmitool -I lanplus -H <TARGET> -U <user> -P <pass> sol activate` gives pre-OS console access — equivalent to physical keyboard
- **Impact**: BMC access = full server control below the OS: power cycle, boot from attacker media, read console output, modify BIOS settings, access virtual media. This persists through OS reinstallation.
- **Escalate**: BMC credentials often reused across the fleet; one BMC → test all others in the subnet. iLO/iDRAC web UIs expose server hostname, OS, and network config → feed back into network topology.

**Extend with your own knowledge**: BMC firmware vulnerabilities (iLO, iDRAC CVEs) and vendor-specific exploitation techniques. Search the web for current advisories affecting the identified BMC version.

---

## Phase 4.2 — Printers, UPS, and Embedded Network Devices

Network-attached printers, UPS systems, PDUs, and appliances are overlooked targets that often have default credentials, exposed SNMP, and internal network visibility.

- **Signal**: TCP 9100 (JetDirect/RAW print), TCP 631 (IPP), TCP 515 (LPD), UDP 161 (SNMP), TCP 80/443 (management web UI), TCP 23 (telnet admin)
- **Hypothesis**: these devices ship with default credentials, rarely receive security patches, expose SNMP with `public` community string, and can leak internal network information, stored documents, and credentials
- **Mandatory checks**:
  1. **SNMP enumeration**: `snmpwalk -v2c -c public <TARGET> 1.3.6.1.2.1.1` for system info; walk the full MIB for network interfaces (`1.3.6.1.2.1.4.20`), ARP tables, routing tables — this reveals the internal network topology from the device's perspective
  2. **Web UI access + default credentials**: browse the management interface; test vendor defaults (HP printers: `admin/no password` or `admin/admin`; Xerox: `admin/1111`; Brother: `admin/access`; APC UPS: `apc/apc`; Eaton: `admin/admin`; CyberPower: `device/device`). Use the 4 default password databases + your own knowledge.
  3. **PJL/PCL probe** (printers): `printf '\033%%-12345X@PJL INFO ID\r\n\033%%-12345X' | nc <TARGET> 9100` — reveals printer model; `@PJL FSDIRLIST NAME="0:\" ENTRY=1 COUNT=99` lists filesystem; stored print jobs may contain sensitive documents
  4. **IPP enumeration**: `ipptool -tv ipp://<TARGET>/ipp/print get-printer-attributes.test` reveals printer capabilities, firmware version, and queued jobs
  5. **Telnet admin**: `nc <TARGET> 23` — many embedded devices still expose telnet admin with default or no credentials
- **Impact**: SNMP read-write access → change network config, poison ARP, intercept traffic. Printer access → retrieve stored documents, use as pivot point. UPS management → potential for physical disruption (power cycling).
- **Escalate**: SNMP community strings are often reused across devices; network topology from SNMP feeds back into the engagement map.

**Extend with your own knowledge**: printer-specific exploits (PRET toolkit), UPS-specific vulnerabilities, embedded device firmware CVEs. Search the web for vulnerabilities affecting the identified device model and firmware version.

---

## Phase 4.3 — ICS/SCADA Protocol Triage

Industrial control system protocols on the network require extreme caution — they can cause physical damage. Triage only; do not send write commands without explicit ICS-specific authorization.

- **Signal**: TCP 502 (Modbus), UDP 47808 (BACnet), TCP 20000 (DNP3), TCP 102 (S7comm/Siemens), TCP 44818 (EtherNet/IP/CIP), TCP 4840 (OPC-UA), TCP 2404 (IEC 60870-5-104), TCP 18245-18246 (GE SRTP)
- **Hypothesis**: ICS protocols were designed for isolated networks and typically lack authentication; if reachable from the corporate network, they may allow unauthorized read/write of process variables
- **Mandatory checks (read-only)**:
  1. **Protocol identification**: `nmap -sV -p 502,47808,20000,102,44818,4840 --script modbus-discover,bacnet-info,s7-info <TARGET>`
  2. **Modbus (read-only)**: read holding registers and coil status to identify the device type and firmware — `modbus-cli --read-holding-registers 0 10 <TARGET>` — **NEVER write registers**
  3. **BACnet**: `bacnet-discover` or `nmap --script bacnet-info` to enumerate device objects, names, and locations
  4. **OPC-UA**: connect with an OPC-UA client (e.g., `opcua-commander` or FreeOpcUa) to enumerate the address space without writing
- **Impact**: read access to ICS protocols reveals the physical process topology, device types, firmware versions, and process variable names. Write access (if mistakenly available) could cause physical damage.
- **STOP GATE**: any write capability on ICS protocols requires separate ICS-specific authorization with the plant operator present. Record the read-only evidence and gate.

**Extend with your own knowledge**: ICS/SCADA-specific tools and techniques, Purdue model implications, vendor-specific protocol quirks. Search the web for advisories affecting the identified PLC/RTU model.

---

## Phase 5 — Safe Per-Service Baseline Probes
Run one low-risk proof per service family, then route deeper.
```bash
# SMB: dialect/signing/share exposure; no recursive download here
nmap --script smb-protocols,smb2-security-mode,smb2-time -p445 <TARGET> -oA svc-enum/nmap/smb_baseline
smbclient -L //<TARGET>/ -N -m SMB3 | tee svc-enum/banners/<TARGET>_smb_null.txt

# FTP: anonymous and TLS posture; no upload/delete tests without approval
nmap --script ftp-anon,ftp-syst -p21 <TARGET> -oA svc-enum/nmap/ftp_baseline
openssl s_client -connect <TARGET>:21 -starttls ftp </dev/null 2>/dev/null | head -40

# DNS/SNMP: single-server checks; avoid broad walks until scoped
nmap --script dns-nsid,dns-recursion -sU -p53 <TARGET> -oA svc-enum/nmap/dns_baseline
dig @<TARGET> <domain> AXFR | tee svc-enum/banners/<TARGET>_axfr.txt
snmpwalk -v2c -c public -t 2 -r 1 <TARGET> 1.3.6.1.2.1.1 | tee svc-enum/banners/<TARGET>_snmp_system.txt

# Mail: capability banner and STARTTLS; no real message delivery proof here
nmap --script smtp-commands,smtp-open-relay -p25,465,587 <TARGET> -oA svc-enum/nmap/smtp_baseline
swaks --server <TARGET> --quit-after EHLO | tee svc-enum/banners/<TARGET>_smtp_ehlo.txt
```
If a baseline probe exposes data (anonymous share, FTP listing, SNMP system/user/process info, AXFR, open relay indicator), stop broad probing and preserve evidence before continuing.

---

## Phase 6 — Credential-Proof Boundaries
Credential handling is where service methodology turns into risk. Keep proof narrow.
```bash
# Approved single credential check against one service; capture success/failure only
netexec smb <TARGET> -u '<USER>' -p '<PASSWORD>' --shares | tee svc-enum/creds/<TARGET>_smb_proof.txt
ssh -o BatchMode=yes -o ConnectTimeout=5 <USER>@<TARGET> 'id; hostname' \
  | tee svc-enum/creds/<TARGET>_ssh_proof.txt
xfreerdp /v:<TARGET> /u:<USER> /p:'<PASSWORD>' /cert:ignore /auth-only \
  | tee svc-enum/creds/<TARGET>_rdp_authonly.txt
```
Boundaries:
- One provided credential against the intended service is an auth proof, not a password attack.
- User enumeration (`VRFY`, Kerberos validation, RID cycling) may be sensitive; throttle and confirm it is in scope.
- Password spraying, brute force, default-credential sweeps, password reuse testing, and MFA push tests require explicit RoE language.
- If a login grants shell, database admin, file write, or mailbox access, stop and gate before post-auth actions.

### Default Credential Verification (mandatory for every login surface)

For EVERY service with a login interface discovered during enumeration — web UIs, database consoles, admin panels, BMC interfaces, network devices, printers — you MUST check for default credentials before concluding the service is secured:

1. **Identify the product and version** from banner/fingerprint
2. **Check these sources** in order:
   - https://default-password.info/ — searchable by vendor/product
   - https://cirt.net/passwords/ — 531 vendors, 2109 default passwords
   - https://www.passwordsdatabase.com/ — searchable default password database
   - https://github.com/ihebski/DefaultCreds-cheat-sheet — aggregated CSV + CLI tool (`creds search <product>`)
3. **Use your own knowledge** of default credentials for the specific product
4. **Test ONE credential pair at a time** — this is a default credential check, not a brute-force attack
5. **Record each attempt**: product, credential tested (redact passwords in logs), result (success/fail/lockout)

Common high-value default credential targets on internal networks:
- Databases: MySQL `root/empty`, PostgreSQL `postgres/postgres`, MongoDB no auth, Redis no auth, MSSQL `sa/empty or sa/sa`
- Web consoles: Jenkins `admin/admin` or no auth on setup, Grafana `admin/admin`, Kibana no auth, Elasticsearch no auth, Prometheus no auth, Spring Boot Actuator no auth
- Network devices: Cisco `cisco/cisco` or `admin/admin`, MikroTik `admin/empty`, Ubiquiti `ubnt/ubnt`
- BMC/IPMI: Dell iDRAC `root/calvin`, Supermicro `ADMIN/ADMIN`, HP iLO `Administrator/<label>`
- Printers: HP `admin/empty`, Xerox `admin/1111`, Brother `admin/access`
- UPS/PDU: APC `apc/apc`, Eaton `admin/admin`

**This is not a brute-force attack** — you are testing a single known default credential pair per product. This is covered under standard penetration testing rules of engagement and is distinct from password spraying or dictionary attacks.

---

## Phase 7 — Stop Conditions and High-Risk Gates
Stop and ask for explicit authorization or load the specialist exploitation skill when you hit:
1. **Write capability:** upload, delete, database update, Redis `CONFIG SET`, NFS write, SMB write, mail send, queue publish.
2. **Code execution path:** `xp_cmdshell`, Jenkins script console, distcc compile, exposed Docker/API, command-capable admin console.
3. **Credential material:** hashes, private keys, tickets, mailbox contents, database rows, config backups, LAPS-like secrets.
4. **Service disruption risk:** DoS NSE scripts, full SNMP walks on fragile devices, industrial/OT protocols, printer firmware actions.
5. **Pivoting/relay:** open proxy use against third parties, FTP bounce, SOCKS pivot, NTLM relay/coercion, VPN login.
6. **Authentication at scale:** spraying, brute-force, default password sweeps, or credential stuffing.

Gate note template:
```text
Observed: <host:port service condition>
Proof captured: <artifact path>
Risk of next step: <write/RCE/secrets/DoS/pivot/auth-scale>
Requested authorization: <specific next command or specialist workflow>
```

---

## Phase 8 — Reporting and Handoff
Create one row per finding candidate and one row per routed workflow. Do not bury the client in raw ports.
```bash
cat > svc-enum/evidence/service-findings.csv <<'EOF'
host,port,proto,service,confidence,evidence,impact,next_skill,status
<TARGET>,445,tcp,SMB,high,svc-enum/nmap/smb_baseline.nmap,Guest share listing,network-smb-enum-shares,route
EOF

# Bundle non-secret evidence for review
find svc-enum -type f \( -name '*.nmap' -o -name '*.txt' -o -name '*.csv' \) \
  ! -path '*/creds/*' -print | sort > svc-enum/evidence/artifact-index.txt
```
Finding quality bar:
- Claim only what the evidence proves.
- Separate **exposure** (service reachable), **misconfiguration** (anonymous access/open relay), **vulnerability** (validated affected version/behavior), and **impact** (what data/action was proven).
- Include route recommendations: which specialist workflow should continue and what gate is required.

---

## MITRE ATT&CK Mapping

| Technique | ATT&CK ID |
|-----------|-----------|
| Network Service Discovery | T1046 |
| Remote System Discovery | T1018 |
| Software Discovery | T1518 |
| System Service Discovery | T1007 |
| Active Scanning: Port Scanning | T1595.001 |
| Active Scanning: Vulnerability Scanning | T1595.002 |
| Valid Accounts | T1078 |

---

## Pitfalls

1. **Treating ports as services.** `8443` may be a proxy, Java admin console, API gateway, or custom TLS daemon. Validate behavior.
2. **Trusting banners for CVEs.** Backports, reverse proxies, and appliance wrappers make raw version strings unreliable.
3. **Running wildcard NSE families.** `--script smb-*` or `http-*` can include intrusive checks; choose named scripts.
4. **Skipping UDP.** SNMP, DNS, NFS/RPC, TFTP, IPMI, MSSQL Browser, and VPN/IKE often contain the most valuable findings.
5. **Downloading too much.** Anonymous file access is proven with listings and one benign sample, not wholesale data collection.
6. **Confusing an auth proof with permission to operate.** Successful SSH/RDP/DB login is a gate, not a mandate to explore the host.
7. **Using production credentials in shell history.** Prefer prompts, protected env files, or vault-backed tooling; clean up afterward.
8. **Reporting every open port as a finding.** Open ports are context. Findings need unsafe exposure, weak config, vulnerable behavior, or business impact.
9. **Ignoring AD/web boundaries.** DC LDAP/Kerberos object enumeration belongs in `ad-methodology-enum`; app-layer testing belongs in `web-methodology`.
10. **Skipping default credential checks.** The single most common finding on internal network assessments. If a service has a login, it has a default password to test.
11. **Ignoring BMC/IPMI.** Out-of-band management interfaces provide server access below the OS. One default-credential iDRAC compromises the entire physical server.
12. **Treating unknown ports as unimportant.** `tcpwrapped` or `unknown` on a high port is often a web UI, admin panel, or debug interface — work through the identification protocol.
13. **Sending write commands to ICS protocols.** Read-only enumeration only. Physical damage is possible and irreversible.

---

## OPSEC Notes

- **Noise:** Nmap `-sV`, NSE, login probes, SMB listings, SMTP commands, and SNMP walks are logged by services and network sensors.
- **Rate:** prefer targeted scans and named scripts on production; full-port discovery should already be complete before this skill.
- **Artifacts:** TCP connect scans create completed sessions; RDP probes expose `mstshash`-style client artifacts; mail probes can hit SMTP logs.
- **Credentials:** do not spray or reuse credentials outside approved hosts/services. Mask credentials in terminal capture and report artifacts.
- **Data minimization:** if a service exposes customer data, secrets, or mail, capture metadata and a redacted proof, then stop.
- **Pivot safety:** open proxy, FTP bounce, VPN, and SOCKS findings can touch third-party networks; validate only against client-approved endpoints.

---

## Detection Note (Blue Team)

Defenders see service methodology as a sequence: targeted Nmap `-sV/-sC` probes, NSE fingerprints, manual banners from netcat/OpenSSL/curl, then protocol-specific enumeration such as SMB tree connects, DNS AXFR attempts, SNMP `public` queries, SMTP EHLO/VRFY, database handshakes, RDP auth-only attempts, and HTTP requests to odd-port consoles. High-fidelity detections correlate one source validating many services shortly after a port scan, especially named NSE script user agents/probe strings, anonymous SMB/FTP attempts, SNMP community failures, and authentication attempts across multiple protocols. Useful telemetry includes Zeek, NetFlow, firewall accept logs, Windows Security/SMB logs, DNS server logs, mail server logs, database audit logs, VPN/proxy logs, and EDR network connection events.
