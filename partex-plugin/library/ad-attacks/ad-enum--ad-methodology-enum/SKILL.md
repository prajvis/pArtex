---
name: ad-methodology-enum
description: >
  Master Active Directory enumeration methodology for authorized internal
  assessments. Entry point for domain discovery, DNS/Kerberos/LDAP checks,
  authenticated and unauthenticated object enumeration, users/groups/computers,
  SPNs, shares, GPOs, trusts, privileged groups, safe evidence, and routing to
  specialized AD skills.
  Triggers: active directory enum, AD methodology, domain enumeration, ldap enum,
  kerberos enum, users groups computers GPO shares, SPNs, trusts, privileged
  groups, BloodHound routing, internal AD assessment.
version: 1.0.0
action_class: active_attack
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---
# Active Directory Enumeration Methodology

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

## Philosophy
Active Directory work is an evidence-routing problem. Your first job is not to "get DA"; it is to identify the domain, validate protocol posture, map objects and privilege relationships, then route into the right specialist workflow.

Default posture:
1. **Authorized internal assessments only.** Confirm RoE, testing window, source IP/VPN, and credential handling.
2. **Enumerate before exploiting.** DNS, Kerberos, LDAP, SMB, GPO, trusts, and groups usually reveal the shortest path.
3. **Non-destructive by default.** Read-only LDAP/SYSVOL/SMB enumeration first. No spraying, poisoning, relay, ticket extraction, DCSync, or persistence here.
4. **Evidence beats volume.** Save command, timestamp, source host, target DC, bind identity, and minimal output proving the condition.

This skill owns domain entry, safe enumeration, and routing. Deep exploitation lives in sibling `ad-*` skills.

---

## Phase 0 — Scope, Workspace, and Evidence Model
```bash
mkdir -p ad-enum/{nmap,ldap,smb,dns,kerberos,gpo,bloodhound,evidence}
cat > ad-enum/evidence/scope.txt <<'EOF'
Engagement: <CLIENT>
Window/source: <YYYY-MM-DD HH:MM TZ> / <VPN_IP>
Authorized targets: <CIDR/FQDN>
Allowed creds: <none|DOMAIN\\user|user@domain>
Out-of-scope actions: <spray|relay|ticket|DCSync|writes|other>
EOF
```
Evidence rules:
- Save raw output, then derive notes/CSVs; never overwrite originals.
- Redact passwords, hashes, tickets, private keys, LAPS values, and recovery keys.
- Mark findings as **unauthenticated**, **low-priv authenticated**, or **privileged**.
- If a tool prints a secret, stop, secure the artifact, and escalate handling.

---

## Phase 1 — Find DCs and Naming Context

DC signals: DNS(53), Kerberos(88/464), RPC(135), LDAP(389/636), SMB(445), GC(3268/3269), WinRM(5985/5986), ADWS(9389).
```bash
nmap -sV -sC -n -Pn -p53,88,135,139,389,445,464,593,636,3268,3269,5985,5986,9389 \
  -oA ad-enum/nmap/dc_services <DC_OR_CIDR>

netexec smb <CIDR_OR_DC> --generate-hosts-file ad-enum/smb/hosts.generated
netexec smb <DC_IP_OR_FQDN> | tee ad-enum/smb/dc_smb_banner.txt

nslookup -type=SRV _ldap._tcp.dc._msdcs.<domain.local> <DNS_SERVER>
nslookup -type=SRV _kerberos._tcp.<domain.local> <DNS_SERVER>
ldapsearch -x -H ldap://<DC_IP>:389 -s base -b '' \
  defaultNamingContext dnsHostName rootDomainNamingContext supportedLDAPVersion \
  | tee ad-enum/ldap/rootdse.txt
```
Capture: domain FQDN, NetBIOS name, forest root, DC hostnames/IPs, sites, and base DN (`DC=corp,DC=local`).

---

## Phase 2 — DNS and Kerberos Hygiene

Kerberos needs correct names and time. Use FQDNs; IP literals commonly fall back to NTLM.
```bash
cat /etc/resolv.conf
ntpdate -q <DC_IP> || chronyc sources -v

for r in A AAAA NS SOA MX TXT; do dig @<DNS_SERVER> <domain.local> $r +short; done
for srv in _ldap._tcp _kerberos._tcp _kpasswd._tcp _gc._tcp; do
  dig @<DNS_SERVER> ${srv}.<domain.local> SRV +short
done | tee ad-enum/dns/srv_records.txt

# Zone transfer should fail; success is a finding
for ns in $(dig @<DNS_SERVER> <domain.local> NS +short); do
  dig @$ns <domain.local> AXFR | tee ad-enum/dns/axfr_$ns.txt
done
```
Red flags: AXFR allowed, stale host records, exposed AD-integrated DNS write paths, and inconsistent DC/DNS naming.

---

## Phase 3 — Unauthenticated Enumeration

Keep unauthenticated checks read-only and rate-limited.

### LDAP anonymous/null bind
```bash
ldapsearch -x -H ldap://<DC_FQDN> -s base -b '' '*' '+' | tee ad-enum/ldap/anon_rootdse.txt
ldapsearch -x -H ldap://<DC_FQDN> -D '' -w '' -b '<BASE_DN>' '(objectClass=*)' \
  sAMAccountName objectClass memberOf | tee ad-enum/ldap/anon_subtree.txt
netexec ldap <DC_FQDN> -u '' -p '' --query '(sAMAccountName=*)' '' \
  | tee ad-enum/ldap/nxc_null_users.txt
```
### SMB null/guest
```bash
smbclient -L //<DC_FQDN>/ -U '%' -m SMB3 | tee ad-enum/smb/null_smbclient.txt
smbmap -H <DC_FQDN> -u '' -p '' -P 445 | tee ad-enum/smb/null_smbmap.txt
netexec smb <DC_FQDN> -u '' -p '' --shares | tee ad-enum/smb/null_shares.txt
netexec smb <DC_FQDN> -u 'guest' -p '' --shares | tee ad-enum/smb/guest_shares.txt
```
If user validation is explicitly in scope, use low-rate Kerberos validation only (`kerbrute userenum` or Nmap `krb5-enum-users`) against a client-approved list. Stop if anonymous LDAP/SMB returns users, groups, shares, or policy; preserve it and write it up. Do not pivot into spraying or relay here.

---

## Phase 4 — Protocol Security Posture Checks

These checks decide whether later relay/coercion paths are viable; they are not exploitation.
```bash
# SMB signing posture; signing:False on members is relay-relevant
netexec smb <CIDR> | tee ad-enum/smb/signing_posture.txt

# LDAP signing/channel-binding summary from DCs
netexec ldap <DC_FQDN> | tee ad-enum/ldap/signing_channel_binding.txt

# LDAPS availability and certificate identity
openssl s_client -connect <DC_FQDN>:636 -showcerts </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName \
  | tee ad-enum/ldap/ldaps_cert.txt
```
Routing signals:
- SMB signing disabled or LDAP signing/channel binding weak → `ad-ntlm-relay-coercion`.
- SPN-bearing user accounts / legacy RC4 → `ad-kerberoasting`.
- Enterprise CA or certificate templates → `adcs-abuse`.

---

## Phase 5 — Authenticated LDAP Baseline

With approved low-privileged credentials, enumerate read-only. Prefer LDAPS or Kerberos/GSSAPI where available.
```bash
ldapdomaindump <DC_FQDN> -u '<DOMAIN>\\<user>' -p '<password>' \
  --no-json --no-grep -o ad-enum/ldap/ldapdomaindump

ldapsearch -x -H ldap://<DC_FQDN> -D '<DOMAIN>\\<user>' -w '<password>' \
  -b '<BASE_DN>' '(objectClass=domainDNS)' name objectSid ms-DS-MachineAccountQuota \
  | tee ad-enum/ldap/domain_attrs.txt

ldapsearch -x -H ldap://<DC_FQDN> -D '<DOMAIN>\\<user>' -w '<password>' \
  -b '<BASE_DN>' '(&(objectCategory=person)(objectClass=user))' \
  sAMAccountName userPrincipalName memberOf adminCount userAccountControl pwdLastSet lastLogonTimestamp servicePrincipalName description \
  | tee ad-enum/ldap/users.ldif
```
Windows-native / PowerView equivalents:
```powershell
whoami /all; nltest /dsgetdc:<domain.local>; net user /domain
Import-Module .\PowerView.ps1
Get-Domain; Get-DomainController | select Name,IPAddress,SiteName,OperatingSystem
Get-DomainPolicyData | select -Expand SystemAccess
Get-DomainUser -Properties samaccountname,memberof,admincount,useraccountcontrol,pwdlastset,lastlogontimestamp,serviceprincipalname,description
Get-DomainGroup -Properties samaccountname,member,admincount
Get-DomainComputer -Properties dnshostname,operatingsystem,lastlogontimestamp,useraccountcontrol,serviceprincipalname
```
Capture: password/lockout policy, machine-account quota, functional level, DC OS versions, stale accounts, sensitive descriptions/comments, high-value groups, and service accounts.

---

## Phase 6 — Users, Groups, Computers, and SPNs

Turn raw LDAP into targetable lists without taking secrets.
```bash
awk '/sAMAccountName: /{print $2}' ad-enum/ldap/users.ldif | sort -u > ad-enum/ldap/users.txt
awk '/servicePrincipalName: /{print}' ad-enum/ldap/users.ldif | sort -u > ad-enum/ldap/spns.txt
GetADUsers.py -all -dc-ip <DC_IP> <domain.local>/<user>:'<password>' \
  | tee ad-enum/ldap/impacket_users.txt

# Discovery only; requesting roastable tickets routes to ad-kerberoasting
GetUserSPNs.py -dc-ip <DC_IP> <domain.local>/<user>:'<password>' \
  | tee ad-enum/kerberos/spn_discovery.txt
```
```powershell
Get-DomainUser -AdminCount 1 -Properties samaccountname,memberof,pwdlastset,lastlogontimestamp
"Domain Admins","Enterprise Admins","Administrators" | % { Get-DomainGroupMember $_ -Recurse }
Get-DomainUser -SPN -Properties samaccountname,serviceprincipalname,msds-supportedencryptiontypes,pwdlastset
Get-DomainComputer -TrustedToAuth -Properties dnshostname,msds-allowedtodelegateto
Get-DomainComputer -Unconstrained -Properties dnshostname,useraccountcontrol
```
Interpretation:
- `adminCount=1` means protected admin lineage; verify current membership before claiming privilege.
- SPN-bearing users are roast candidates, but this skill stops at discovery.
- Stale enabled users/computers may be hygiene findings or path inputs, not automatic compromise.

---

## Phase 7 — Shares, SYSVOL, GPOs, LAPS, and Trusts

Enumerate read permissions; do not plant files, coerce auth, modify LDAP, or edit GPOs.
```bash
netexec smb <CIDR_OR_HOSTS_FILE> -u '<user>' -p '<password>' --shares \
  | tee ad-enum/smb/auth_shares.txt
smbmap -H <FILE_SERVER_OR_DC> -d <DOMAIN> -u '<user>' -p '<password>' -R \
  | tee ad-enum/smb/smbmap_recursive.txt
smbclient //<DC_FQDN>/SYSVOL -U '<DOMAIN>\\<user>%<password>' -c 'recurse;ls' \
  | tee ad-enum/gpo/sysvol_listing.txt
```
```powershell
Get-DomainGPO | select DisplayName,Name,GPCFileSysPath
Get-DomainOU -Properties distinguishedname,gplink
Get-DomainGPO | ? {$_.DisplayName -like "*laps*"} | select DisplayName,Name,GPCFileSysPath
Get-DomainObject -LDAPFilter '(ms-Mcs-AdmPwdExpirationTime=*)' -Properties dnshostname,ms-Mcs-AdmPwdExpirationTime

Get-DomainTrust; Get-ForestTrust; Get-DomainForeignUser; Get-DomainForeignGroupMember
"Schema Admins","Account Operators","Backup Operators","Server Operators","DnsAdmins" |
  % { Get-DomainGroupMember $_ -Recurse }
```
If you can read LAPS password attributes, treat the value as a secret. Evidence can be delegated read rights plus one redacted proof value.

---

## Phase 8 — Graph Collection and Routing

Use graph collection when broader relationship mapping is allowed. Keep initial collection low-noise; validate paths manually.
```powershell
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL --LDAP
SharpHound.exe --Stealth --LDAP
```
```bash
rusthound-ce -d <domain.local> -u <user> -p '<password>' -c Group,Trusts,ACL,LocalAdmin -z \
  -o ad-enum/bloodhound/
```
| Signal observed | Load this skill |
|---|---|
| BloodHound/SharpHound/RustHound collection or path validation | `ad-bloodhound-attack-paths` |
| SPNs, RC4/AES roasting decisions | `ad-kerberoasting` |
| `DONT_REQ_PREAUTH` users | `ad-asreproasting` |
| SMB signing disabled, LDAP signing/CBT weak, coercion/relay prerequisites | `ad-ntlm-relay-coercion` |
| GenericAll, WriteDACL, WriteOwner, AddMember, ForceChangePassword, shadow credentials | `ad-acl-abuse` |
| Unconstrained/constrained/RBCD delegation attributes | `ad-delegation-abuse` |
| Enterprise CA, templates, ESC paths | `adcs-abuse` |
| Replication rights / DCSync discussion | `ad-dcsync-replication` |
| Pass-the-ticket, overpass-the-hash, silver/golden/diamond ticket paths | `ad-ticket-forgery-lateral-movement` |
| Only host/port/service discovery is needed | `recon-active-network` |

---

## MITRE ATT&CK Mapping

| Technique | ATT&CK ID |
|-----------|-----------|
| Account Discovery: Domain Account | T1087.002 |
| Domain Trust Discovery | T1482 |
| Permission Groups Discovery: Domain Groups | T1069.002 |
| Remote System Discovery | T1018 |
| Network Share Discovery | T1135 |
| System Owner/User Discovery | T1033 |
| Group Policy Discovery | T1615 |

---

## Pitfalls

1. **Using IPs for Kerberos changes the protocol.** Kerberos expects SPNs/FQDNs; IP literals often trigger NTLM.
2. **Skipping time sync breaks valid credentials.** Five minutes of skew can look like bad creds.
3. **Treating `adminCount=1` as current admin.** It can be historical; confirm recursive membership and enabled state.
4. **Dumping everything into the report.** AD output is sensitive noise. Report the smallest proof.
5. **Confusing discovery with authorization to exploit.** SPNs, weak LDAP signing, or replication rights are routing signals, not permission to roast, relay, or DCSync.
6. **Ignoring SYSVOL because access is normal.** Normal domain-user reads can reveal scripts, GPO remnants, deployment paths, and privilege assignments.
7. **Over-trusting graph edges.** Stale sessions, filtered admin tokens, deny logon rights, firewall rules, and disabled accounts break paths.
8. **Missing trusts and foreign principals.** A local-domain finding can become forest-impacting through nested foreign membership.

---

## OPSEC Notes

- **Noise:** LDAP reads and SMB listings are visible. Full SharpHound `All`, recursive share crawling, and subnet-wide NetExec are much louder.
- **Rate:** throttle user validation and wide subnet checks; never run password spraying from this skill.
- **Credential handling:** avoid shell history; prefer prompt-based tools, environment variables with cleanup, or a protected vault workflow.
- **No poisoning/relay by default:** Responder, mitm6, coercion, ntlmrelayx, ticket dumping, and DCSync are separate higher-risk workflows.
- **Production safety:** do not write to shares, alter LDAP attributes, create computer accounts, reset passwords, or modify GPOs during methodology enumeration.

---

## Detection Note (Blue Team)

Defenders see LDAP search bursts from non-admin workstations, SMB tree-connects to many hosts, Kerberos AS-REQ user validation patterns, DNS SRV/AXFR attempts, and BloodHound-like queries for ACLs, sessions, local admins, trusts, and group membership. Strong detections correlate one source querying many object classes (`user`, `group`, `computer`, `groupPolicyContainer`) plus SMB share enumeration and DC RootDSE reads. Useful telemetry includes DC Security logs, Directory Service LDAP diagnostics (2889 unsigned binds), LDAPS CBT events (3074/3075), DNS logs, Zeek/NetFlow, and PowerShell/script-block telemetry for PowerView/SharpHound patterns.
