---
name: pentest-ad
description: "AD/internal network pentest: information gathering → OPSEC lateral movement → privilege escalation & persistence — hypothesis-driven three-phase cheat sheet"
allowed-tools: Read,Grep,Glob,Bash,WebFetch
---

# AD / Internal Network

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read only after the root router selects this directory, and only for explicitly authorized internal network/AD tasks — do not auto-trigger broadly. Every entry is a hypothesis to verify; confirm applicability with current first-hand evidence before acting.

> **Background-first (§8):** Phase 1 enumeration (BloodHound, LDAP queries, topology inference) SHOULD be dispatched as background lanes. Phase 2–3 lateral movement and privilege escalation are serial — see SKILL.md §8 serialization rule.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in Active Directory and internal network penetration. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: authorized foothold obtained, or scope includes AD/Windows/Linux internal networks/message queues/CI/CD.

## Domain Decision Intuition

1. Internal network first principle: zero command line. All information gathering uses BOF/native API/direct LDAP, spawning no cmd.exe or powershell.exe processes
2. Collect > Move > Escalate — see the full picture first (BloodHound); do not escalate privileges the moment you get a shell
3. OPSEC is not "be quiet", it is "look normal" — in-memory operations, native API calls, and LDAP traffic are normal admin behavior
4. Reference: https://lolol.farm/ — combined index of LOLBins/LOLDrivers/LOLRMM/LOT Tunnels/LOLEXFIL. BOF collections: TrustedSec CS-Situational-Awareness-BOF, ajpc500/BOFs, outflanknl/C2-Tool-Collection

---

## Phase 1: Internal Network Information Gathering

> Goal: gather enough information to build the internal network topology, identity relationships, and attack paths without being detected.

### BloodHound CE Full Collection
- **Signal**: hosts in a Windows domain
- **Hypothesis**: the domain contains abusable ACLs, certificate templates, delegation relationships, or cross-domain trusts
- **Verify**: SharpHound v4.3+ collection (new edges: `DCSync`/`SyncLAPSPassword`/`DumpSMSAPassword`/`AddKeyCredentialLink`/`WriteSPN`) → AzureHound collection for Entra ID → BloodHound analyzes shortest paths to DA/domain controllers/CA
- **OPSEC**: SharpHound itself generates large volumes of LDAP queries. Prefer BOF-based LDAP queries instead of full SharpHound collection (such as TrustedSec's SA-LDAPCheck BOF series), or limit collection scope to specific OUs
- **Confirm**: found an abusable path to a high-value target
- **Escalate**: selected path → Active hypothesis queue

### Local Information Enumeration (BOF/native API, zero command line)

> Core OPSEC principle: spawn no cmd.exe / powershell.exe processes. All information gathering is done via BOF or direct Windows API calls.

- **Signal**: obtained a Windows shell (C2 agent / BOF loader)
- **Hypothesis**: local configuration contains credentials, connection strings, trust relationships, and network topology clues
- **Verify**: all operations via BOF or direct syscalls, triggering no create process events:
  - **Current user/privileges**: `GetUserNameExW` + `OpenProcessToken` + `GetTokenInformation(TokenGroups/TokenPrivileges)` — not `whoami`
  - **Network connections**: `GetExtendedTcpTable` / `GetExtendedUdpTable` (IPHLPAPI.dll) — not `netstat`
  - **NIC/DNS/subnets**: `GetAdaptersAddresses` → extract IP, prefix length, DNS servers, DHCP servers — not `ipconfig`
  - **Inbound sessions**: `NetSessionEnum` (netapi32.dll) — not `net session`
  - **Saved credentials**: DPAPI directly decrypts Credential Manager blobs (CryptUnprotectData) — not `cmdkey`
  - **Routing table**: `GetIpForwardTable2` — not `route print`
  - **ARP table**: `GetIpNetTable2` — not `arp -a`
  - **Registry read**: `RegOpenKeyEx` + `RegQueryValueEx` (advapi32.dll) — not `reg query`
  - **Installed software**: enumerate the `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` subkeys with native registry API — not `wmic product`
  - **C2 BOF reference**: TrustedSec CS-Situational-Awareness-BOF collection, ajpc500 BOFs collection — cover most information gathering needs
- **Confirm**: obtained complete local information (users/network/credentials/software), zero process creation events on the EDR side
- **Escalate**: credentials → lateral movement; new subnet → new RECON

### AD Environment Deep Probing (native LDAP queries/BOF)

> Core OPSEC principle: query AD directly over the LDAP protocol, not via net.exe / PowerShell AD cmdlets.

- **Signal**: domain environment, need to collect AD object information
- **Hypothesis**: LDAP queries and ADSI interfaces can replace all command-line AD tools, and LDAP traffic itself is normal domain behavior
- **Verify**: all operations use C2 BOF, or .NET reflectively loaded via `System.DirectoryServices` / `DirectoryEntry`:
  - **Domain controller list**: `DsGetDcName` (netapi32) — not `nltest`
  - **Domain admin group members**: LDAP query `(&(objectClass=user)(memberOf=CN=Domain Admins,...))` — not `net group`
  - **All users/computers**: paged LDAP queries over `(objectClass=user)` / `(objectClass=computer)` — not `Get-ADUser`
  - **SPN accounts**: LDAP query `(servicePrincipalName=*)` — find Kerberoast targets
  - **High-value groups**: recursive LDAP queries for Domain Admins / Enterprise Admins / Schema Admins / Account Operators / Backup Operators / DnsAdmins
  - **Non-default OUs**: LDAP query `(objectClass=organizationalUnit)` to discover non-default OU structures
  - **GPO**: LDAP query `(objectClass=groupPolicyContainer)` — find potentially weakly configured GPOs
  - **Cross-domain trusts**: `DsEnumerateDomainTrusts` (netapi32) — not `nltest /domain_trusts`
  - **BOF reference**: TrustedSec SA-LDAPCheck / SA-DCLocator BOF, Outflank NLTest BOF — cover most AD probing
- **Confirm**: full picture of domain objects (DA/DC/SPN/OU/GPO/trusts), zero process create events in EDR
- **Escalate**: targets selected → enter the lateral movement phase

### Network Topology Inference (native API, no process creation)
- **Signal**: you only know your own machine and need to infer the internal network structure
- **Hypothesis**: ARP/routing/DNS/DHCP information can all be obtained via native APIs, without spawning separate processes
- **Verify**: all via BOF or direct API calls:
  - Live hosts in the same subnet: `GetIpNetTable2` (ARP table, IPHLPAPI) — not `arp -a`
  - Infer subnets from the routing table: `GetIpForwardTable2` (IPHLPAPI) — not `route print`
  - Locate DNS servers: `GetNetworkParams` returns the DNS server list — not `nslookup`
  - DNS forward/reverse queries: `DnsQuery_W` / `DnsQueryEx` (dnsapi.dll) — resolve internal hostnames to infer topology
  - DHCP leases: `DhcpEnumSubnetClients` (dhcpsapi.dll, requires DHCP server privileges) — not `Get-DhcpServerv4Lease`
  - Domain shares: `NetShareEnum` (netapi32.dll) — not `net view`
  - Piece the fragments together: derive the network topology map from ARP (same subnet), routes (cross-subnet), DNS (naming patterns), and shares (file servers)
- **Confirm**: worked out internal network segmentation + domain controller/DNS/file server IPs, zero command line
- **Escalate**: map the topology → decide the next lateral hop

### Message Queue / CI/CD / K8s Non-Traditional Channel Discovery
- **Signal**: traditional SMB/WinRM is heavily monitored; need non-standard lateral channels
- **Hypothesis**: the internal network has message queues/CI/CD/K8s/databases usable as code execution springboards
- **Verify**: port checks via `ConnectEx` / raw socket SYN probes (BOF), no external port scanner → MSSQL directly executes `SELECT * FROM sys.servers` via SQL BOF → K8s reads `/var/run/secrets/kubernetes.io/serviceaccount/token` via KubeHound BOF or `ReadFile` BOF
- **Confirm**: found unmonitored management interfaces or abusable service accounts
- **Escalate**: pick the stealthiest channel → OPSEC lateral movement phase

---

## Phase 2: OPSEC Lateral Movement

> Goal: reach the next target host while looking like normal admin traffic. Prefer the target's own tools (LOL).

### Credential Extraction (no files on disk)
- **Signal**: have local admin or SYSTEM privileges
- **Hypothesis**: memory holds usable plaintext passwords/hashes/tickets
- **Verify**: all via in-memory operations — `CreateToolhelp32Snapshot` + `Process32First/Next` to enumerate processes and find the LSASS PID → nanodump's multiple bypass modes (handle duplication / seclogon leak / process fork / PPL bypass / SSP loading) → `--spoof-callstack` to fool EDR stack walkback → Seatbelt `SecPackageCreds` BOF extracts security package credentials without touching LSASS. Alternative offline extraction — use native registry API (`RegSaveKeyEx`) to dump SAM/SECURITY → secretsdump offline
- **Confirm**: obtained usable NTLM hash or Kerberos ticket, no files dropped
- **Escalate**: PTH/PTT → lateral movement

### PTH / PTT Lateral Movement (LOL style)
- **Signal**: have the target's NTLM hash or Kerberos ticket
- **Hypothesis**: the target credentials can be used for lateral movement over legitimate Windows protocols
- **Verify**: WMI called directly via COM interface (`IWbemServices::ExecMethod`), no wmic.exe → WinRM via WinRS BOF or direct SOAP calls, no winrs.exe → scheduled tasks via `ITaskScheduler` COM interface, no schtasks.exe → services via `OpenSCManager` + `CreateService` native APIs, no sc.exe → RDP Restricted Admin BOF. PTT — Rubeus BOF version `asktgt` + Kerberos ticket injection → all post-Kerberos-auth operations use native APIs
- **Confirm**: commands executed on the target host and results returned
- **Escalate**: new host check-in → restart Phase 1 (collect information on the new host)

### MSSQL Linked Server Chained Lateral Movement (LOL style)
- **Signal**: MSSQL instance has Linked Servers (sysservers is not empty)
- **Hypothesis**: OPENQUERY chaining can use native database features to move laterally hop by hop
- **Verify**: `SELECT * FROM sys.servers` to find links → `EXECUTE ('SELECT * FROM sys.servers') AT [LinkedServer1]` for chained discovery → `EXECUTE ('EXEC xp_cmdshell ''whoami''') AT [LinkedServerN]` for multi-hop execution → each hop uses the MSSQL service account, no external tools introduced
- **Confirm**: commands executed successfully after an N-hop chain
- **Escalate**: hop-by-hop penetration → cross-domain/cross-forest → new RECON

### RMM Tool Abuse Lateral Movement
- **Signal**: target has remote monitoring and management tools installed (TeamViewer/AnyDesk/ScreenConnect/MeshCentral, etc.)
- **Hypothesis**: RMM tools are legitimate remote management channels; their traffic and processes are not scrutinized by EDR
- **Verify**: see the LOLRMM project (https://lolol.farm/) → enumerate installed RMM → extract pre-shared keys/agent keys from RMM configuration → use the RMM's own features to move between targets (that is exactly what they are for)
- **Confirm**: moved between targets over the RMM channel, zero EDR alerts
- **Escalate**: multi-host control → continued lateral movement

### VxLAN/GRE Stateless Tunnel Spoofing
- **Signal**: the internal network uses VxLAN/GRE tunnels; RouterOS enables VxLAN by default
- **Hypothesis**: stateless tunnels need no handshake, so source addresses can be spoofed to inject internal network traffic
- **Verify**: confirm VxLAN/GRE exists → spoof the source address → hijack the entire tunnel when RouterOS has VxLAN enabled by default → inject malicious internal network traffic to reach otherwise unreachable segments
- **Confirm**: traffic successfully reached the target segment
- **Escalate**: internal network traffic hijacking → man-in-the-middle → credential theft

### Dev Tunnels / LOT Tunnels Covert Channels
- **Signal**: need egress C2, but outbound rules are strict
- **Hypothesis**: C2 can be built over legitimate tunnel services, with traffic looking like Microsoft/Cloudflare/Ngrok
- **Verify**: see the LOT Tunnels + LOLC2 projects (https://lolol.farm/) → Dev Tunnels: `code --tunnel` Microsoft-signed binary → WebSocket over SSH → traffic via *.devtunnels.ms → Cloudflare Tunnel / Ngrok / Tailscale Funnel as alternatives
- **Confirm**: C2 communication works; IDS flags it as legitimate cloud service traffic
- **Escalate**: long-term C2 channel → multi-host control

### Kerberos Coerced Authentication Reflection Lateral Movement
- **Signal**: DNS records can be registered in the domain (allowed by default), or DCOM OXID resolution can be triggered
- **Hypothesis**: the target machine can be coerced to authenticate to us, then its Kerberos ticket reflected back to the target's own services
- **Verify**: Ghost SPNs — find ghost (unresolvable) SPNs on computer objects → register the matching DNS name pointing to the attacker → PrinterBug/PetitPotam coerced authentication → capture the Kerberos AP-REQ → reflect it to the target's own SMB (CVE-2025-58726, fixed in Server 2025). DCOM OXID resolution — craft a special hostname containing a CMTI blob → register DNS → trigger OXID resolution → relay Kerberos to ADCS Web Enrollment
- **Confirm**: accessed the target's SMB as its machine account or obtained an ADCS certificate
- **Escalate**: machine account → SYSTEM → machine account on the DC → DCSync

### Windows Admin Center Reflection RPE (CVE-2026-26119)
- **Signal**: target runs Windows Admin Center (ports 443/6516)
- **Hypothesis**: WAC uses Kestrel (not IIS) and EPA is not implemented → machine authentication can be reflected to the WAC REST API → PowerShell execution
- **Verify**: low-privilege domain user → coerce the target machine to authenticate to WAC → reflect the authentication to the WAC REST API → PowerShell execution endpoint → if on an AD CS server → Golden Certificate → full domain controller control
- **Confirm**: arbitrary PowerShell commands executed on WAC
- **Escalate**: PowerShell → credential extraction → domain controller

---

## Phase 3: Privilege Escalation and Persistence

> Goal: escalate from the current privilege level to SYSTEM/DA and build covert, persistent control.

### ADCS ESC14-17 (certificate attacks beyond ESC13)
- **Signal**: ADCS exists and regular ESC1-13 are not usable
- **Hypothesis**: the ESC14-17 variants discovered in 2025 can bypass earlier fixes
- **Verify**: Certify `find /vulnerable` → ESC14 — weak explicit mapping (altSecurityIdentities writable, four sub-variants: direct overwrite/mail attribute manipulation/DNSHostName manipulation/X509SubjectOnly) → ESC15 (CVE-2024-49019) — v1 template Application Policy overrides EKU → ESC16 — CA globally omits the security extension + StrongCertificateBindingEnforcement set to 0/1 → Certighost (new 2026 ADCS vulnerability, PoC published)
- **Confirm**: obtained the target account's certificate via ESC14-17, PKINIT authentication succeeded
- **Escalate**: domain admin TGT → DCSync → full domain control

### BadSuccessor dMSA → Domain Admin
- **Signal**: Windows Server 2025 domain environment; dMSA is configured or its permissions are writable
- **Hypothesis**: dMSA delegation permissions can be abused to force the DC to issue tickets
- **Verify**: audit dMSA permission assignments → find an exploitable delegation chain → force the DC to issue Kerberos tickets for DA/domain controller accounts → can even extract all users' NTLM hashes without touching the DC
- **Confirm**: obtained a DA Kerberos TGT or any user's NTLM hash
- **Escalate**: full domain control

### DCSync + Golden Ticket + Cross-Forest
- **Signal**: have domain admin privileges or Replication-Get-Changes-All rights
- **Hypothesis**: the krbtgt hash can be extracted to forge any ticket and extend cross-forest
- **Verify**: Get-DomainController → Execute-DCSync to extract the krbtgt hash → Golden Ticket forgery → if cross-forest trusts exist, inject the Enterprise Admins SID → cross-forest access
- **Confirm**: accessed cross-forest resources as Enterprise Admin
- **Escalate**: multi-domain/multi-forest control

### 9 AD Persistence Techniques
- **Signal**: have domain admin privileges and need long-term access
- **Hypothesis**: multiple mechanisms can independently restore domain admin — if the blue team removes one, the others survive
- **Verify**: (1) DSRM password sync (2) DCShadow fake DC replication injection (3) custom SSP DLL intercepting authentication credentials (4) SID History injection of the Enterprise Admins SID (5) AdminSDHolder malicious ACL — SDProp syncs to all privileged groups every 60 minutes (6) Golden Certificate — export the CA private key + import the CA certificate (7) delegation backdoor — unconstrained delegation + Printer Bug (8) Custom SSP (9) BadSuccessor dMSA fallback path
- **Confirm**: after the blue team cleans up malicious accounts, domain admin can still be restored
- **Escalate**: long-term covert access → continuous data collection

### WMI Event Subscription Fileless Persistence
- **Signal**: Windows environment needs covert persistence
- **Hypothesis**: WMI event subscriptions can trigger a payload without any files on disk
- **Verify**: __EventFilter + __FilterToConsumerBinding + __CommandLineEventConsumer → subscribe to system events (process start/service creation/user logon) → trigger a PowerShell payload → GadgetToJScript → WMI event chain spreads across machines
- **Confirm**: payload executes automatically after reboot/logon
- **Escalate**: multi-layer combination — WMI + registry Run + scheduled tasks + COM hijacking + DLL hijacking

### ADFS Device Registration Persistence + Golden JWT
- **Signal**: ADFS 2016+ and DRS is not disabled
- **Hypothesis**: ADFS DRS can be abused via OAuth2 Device Code Phishing to register an attacker device and obtain a PRT
- **Verify**: OAuth2 Device Code Phishing → register the attacker device's msDS-Device → generate a PRT → long-term persistence → the ADFS signing key signs both SAML and JWT → Golden JWT extends Golden SAML
- **Confirm**: still able to authenticate via PRT after the blue team rotates AD passwords
- **Escalate**: impersonation across OAuth2 apps → cloud resource access

### AAD Connect Password Extraction → Cloud Persistence
- **Signal**: target uses Azure AD Connect to sync on-premises AD to Azure
- **Hypothesis**: the AAD Connect server stores sync credentials that can be extracted and used for cloud access
- **Verify**: extract sync credentials from the AAD Connect server → pivot Kerberos tickets to the cloud → Azure resource access → Entra ID backdoor (see below)
- **Confirm**: successfully accessed the Azure subscription with sync credentials
- **Escalate**: Azure subscription control → cloud-side persistence

### Entra ID Hybrid Persistence
- **Signal**: target uses Entra ID (Azure AD) + on-premises AD hybrid
- **Hypothesis**: cloud-side backdoors can bypass on-premises AD hardening
- **Verify**: see EntraGoat's six scenarios (https://github.com/Semperis/EntraGoat) → Service Principal ownership abuse / App-Only Graph permission privilege escalation / Group Membership abuse / PIM activation escape / Administrative Units boundary break / CBA certificate authentication abuse → Conditional Access bypass (resource exclusion gaps + sccauth as Token Broker replacement + Azure AD Graph API covert recon)
- **Confirm**: obtained Global Admin from the Entra ID side or synced back to on-premises AD
- **Escalate**: hybrid persistence → backdoors on both sides → cleaning one side is useless

### LSA Protection Bypass + Credential Dump (nanodump methodology)
- **Signal**: need to extract credentials from LSASS but PPL/EDR protection is active
- **Hypothesis**: there are multiple bypass layers; just pick the one matching the target environment
- **Verify**: handle duplication (reuse an existing LSASS handle) → handle elevation (PROCESS_QUERY_LIMITED_INFORMATION → full access) → seclogon leak (three variants) → process fork (dump the cloned process) → PssNtCaptureSnapshot (avoid reading LSASS directly) → Silent Process Exit/WerFault → PPL bypass (pick the exploit by Windows build) → SSP loading (inject directly into LSASS via named pipe) → `--spoof-callstack` disguise throughout
- **Confirm**: successfully dumped LSASS with no EDR alert
- **Escalate**: credential extraction → lateral movement → domain controller

### Reference Projects Quick Lookup

| Need | Reference project | URL |
|------|---------|------|
| Windows native tools | LOLBAS | https://lolbas-project.github.io/ |
| AD native commands | LOLAD | https://lolol.farm/ → LOLAD |
| Vulnerable drivers | LOLDrivers | https://www.loldrivers.io/ |
| RMM tools | LOLRMM | https://lolol.farm/ → LOLRMM |
| Tunnels/C2 | LOT Tunnels + LOLC2 | https://lolol.farm/ → LOT Tunnels |
| Data exfiltration methods | LOLEXFIL | https://lolol.farm/ → LOLEXFIL |
| Windows/AD command quick reference | WADComs | https://wadcoms.github.io/ |
| Persistence mechanisms | Persistence Info | https://lolol.farm/ → Persistence Info |
| ESXi native tools | LOLESXi | https://lolol.farm/ → LOLESXi |
| Entra ID attack lab | EntraGoat | https://github.com/Semperis/EntraGoat |

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/ad-attacks/acl-abuse--ad-acl-abuse` (elite, 25/30) — Active Directory ACL/ACE enumeration and controlled abuse for authorized internal assessments: security descriptors, BloodHound ACL edge val
- `library/ad-attacks/ad-methodology--active-directory-technique` (elite, 25/30) — Auth assessment: AD decision support; LDAP/SMB/Kerberos, BloodHound graph, ADCS, NTLM relay risk, ACL/trust paths, evidence-first routing.
- `library/ad-attacks/adcs--domain-escalation` (elite, 25/30) — Active Directory Certificate Services (AD CS) domain escalation techniques. Use this skill whenever the user mentions AD CS, certificate tem
- `library/ad-attacks/asrep--ad-asreproasting` (elite, 25/30) — Active Directory ASREPRoasting workflow: discover accounts with Kerberos pre-authentication disabled, request AS-REP material safely, crack 
- `library/ad-attacks/cred-dumping--mimikatz` (elite, 25/30) — Auth/lab ref: Mimikatz secret-exposure audit; LSASS, DPAPI, Kerberos tickets/keys, token/ticket artifacts, Windows lab validation.
- `library/ad-attacks/kerberoast--kerberoast` (elite, 25/30) — Kerberoasting attack methodology for Active Directory penetration testing. Use this skill whenever the user mentions kerberoasting, TGS tick
- `library/ad-attacks/kerberos-advanced--kerberos-advanced-attack` (elite, 25/30) — 高级 Kerberos 协议攻击技术集合。当基础 Kerberoasting/AS-REP Roasting 和委派攻击不够用时，使用本技能中的高级技术。覆盖 sAMAccountName spoofing (noPac/CVE-2021-42278)、Kerberos rela
- `library/ad-attacks/lateral-tools--impacket` (elite, 25/30) — Auth/lab ref: Python toolkit for SMB/Kerberos/NTLM/LDAP protocol testing in Active Directory.
- `library/ad-attacks/ticket-harvesting--harvesting-tickets-from-linux` (elite, 25/30) — Harvest Kerberos tickets from Linux systems during post-exploitation. Use this skill whenever you have shell access to a Linux machine and n
- `library/ad-attacks/trust-attacks--external-forest-domain-oneway-inbound` (elite, 25/30) — Active Directory external forest trust exploitation methodology. Use this skill whenever the user mentions forest trusts, cross-domain acces
- `library/ad-attacks/bloodhound-paths--mapping-attack-paths-with-bloodhound-ce` (elite, 24/30) — Collect Active Directory data with SharpHound and Entra ID data with AzureHound, ingest into BloodHound Community Edition, and analyze on-pr
- `library/ad-attacks/ad-persistence--golden-dmsa-gmsa` (strong, 22/30) — Execute Golden gMSA/dMSA attacks to derive managed service account passwords offline. Use this skill whenever the user mentions gMSA, dMSA, 
…41 more: `grep -i <keyword> library/INDEX.tsv | grep ad.md`
