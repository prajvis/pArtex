---
name: network-mail-services
description: >
  SMTP, POP3, and IMAP service testing for authorized internal assessments:
  mail service discovery, banner/capability enumeration, STARTTLS/TLS posture,
  safe open-relay validation, bounded user-enumeration checks with VRFY/EXPN/RCPT,
  and narrow mailbox authentication proof with provided credentials. Triggers:
  SMTP, SMTPS, submission, POP3, IMAP, open relay, STARTTLS, swaks,
  smtp-user-enum, VRFY, EXPN, mailbox auth proof, mail capability enumeration.
version: 1.0.0
action_class: active_recon
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---
# Network Mail Services Testing

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

## Philosophy
Mail testing is high-signal and high-risk: a single probe can create a message,
trigger a bounce, disclose user validity, or interact with anti-spam controls. The
safe default is to prove configuration and exposure without sending real mail,
reading mailbox contents, spraying passwords, or conducting phishing.
Operating principles:
1. **Authorized internal assessments only.** Confirm target MX/host scope, source
   IP, testing window, relay boundaries, and credential rules before probing.
2. **Prefer capabilities over content.** EHLO, CAPA, IMAP CAPABILITY, TLS
   certificates, and status metadata usually prove posture without touching mail.
3. **Non-delivery relay proof.** Validate relay behavior with controlled RCPT and
   transcript evidence; do not deliver spam or phishing messages.
4. **Enumeration is gated.** VRFY/EXPN/RCPT can expose valid users and feed later
   attacks; sample minimally unless RoE explicitly allows a bounded list.
5. **Mailbox proof stops at metadata.** With provided credentials, prove login and
   mailbox existence with counts/headers only; do not retrieve message bodies.
## Phase 0 — Scope, Workspace, and Evidence Model
```bash
mkdir -p mail-enum/{raw,nmap,dns,banners,tls,smtp,pop3,imap,auth,relay,evidence}
cat > mail-enum/evidence/scope.txt <<'EOF'
Engagement: <CLIENT>
Window/source: <YYYY-MM-DD HH:MM TZ> / <VPN_IP_OR_JUMPBOX>
Authorized mail targets: <CIDR/FQDN/IP_LIST/MX_RECORDS>
Allowed sender domains: <client-owned domains or none>
Allowed recipients: <tester inboxes only | internal proof accounts>
Provided credentials: <none | user list with explicit services>
Explicitly out-of-scope: spam, phishing, attachment delivery, credential spraying,
mailbox content review, account lockout testing, external relay use
EOF
```
Evidence rules:
- Capture command, timestamp, source host, target, port, TLS mode, and tool version.
- Save raw protocol transcripts (`swaks`, `openssl s_client`, `nmap`) unchanged.
- Redact usernames if the finding is about enumeration at scale; redact all
  passwords, auth tokens, session IDs, message IDs, and email body content.
- Use tester-controlled addresses such as `<tester>@<client-domain>` or a clearly
  approved sink mailbox. Never use unrelated third-party recipients.
- If a probe queues or delivers a message unexpectedly, stop and record the exact
  transcript before additional relay testing.
## Phase 1 — Discover Mail Hosts and Ports
Start from host discovery outputs, then identify direct mail endpoints and MX
routing. Mail often appears on default ports and on non-standard submission
interfaces behind load balancers or gateways.
```bash
# DNS MX and related mail posture for an owned domain
dig +short MX <DOMAIN> | sort -n | tee mail-enum/dns/<DOMAIN>_mx.txt
dig +short TXT <DOMAIN> | tee mail-enum/dns/<DOMAIN>_txt.txt
dig +short TXT _dmarc.<DOMAIN> | tee mail-enum/dns/<DOMAIN>_dmarc.txt
# Targeted service scan for classic mail ports
nmap -sV -sC -n -Pn -p 25,465,587,110,995,143,993 \
  --version-light -oA mail-enum/nmap/mail_baseline <TARGETS>
# Named NSE scripts only; avoid brute/dos/intrusive script categories
nmap -sV -n -Pn -p 25,465,587 \
  --script smtp-commands,smtp-ntlm-info \
  -oA mail-enum/nmap/smtp_capabilities <TARGET>
nmap -sV -n -Pn -p 110,995 --script pop3-capabilities,pop3-ntlm-info \
  -oA mail-enum/nmap/pop3_capabilities <TARGET>
nmap -sV -n -Pn -p 143,993 --script imap-capabilities,imap-ntlm-info \
  -oA mail-enum/nmap/imap_capabilities <TARGET>
```
Triage each host: **role** (MX, submission, mailbox, gateway), **direct origin?**,
**TLS required?**, **auth offered?**, **user enum possible?**, **relay risk?**,
**credential proof allowed?**
## Phase 2 — SMTP Banner, EHLO, and STARTTLS
SMTP posture starts with banner, EHLO extensions, authentication mechanisms,
STARTTLS support, and certificate identity. Test 25, 587, and 465 according to
how the service is exposed.
```bash
# Plain SMTP or submission: no message sent, quit after EHLO
swaks --server <TARGET> --port 25 --quit-after EHLO \
  | tee mail-enum/smtp/<TARGET>_25_ehlo.txt
swaks --server <TARGET> --port 587 --quit-after EHLO \
  | tee mail-enum/smtp/<TARGET>_587_ehlo.txt
# STARTTLS posture; capture negotiated cert and EHLO-after-TLS extensions
swaks --server <TARGET> --port 587 --tls --quit-after EHLO \
  | tee mail-enum/smtp/<TARGET>_587_starttls_ehlo.txt
openssl s_client -starttls smtp -connect <TARGET>:25 -servername <FQDN> \
  -showcerts </dev/null 2>&1 | tee mail-enum/tls/<TARGET>_25_starttls.txt
# Implicit TLS SMTP on 465
openssl s_client -connect <TARGET>:465 -servername <FQDN> -showcerts </dev/null 2>&1 \
  | tee mail-enum/tls/<TARGET>_465_smtps.txt
```
Review for:
- `STARTTLS` missing on submission ports, weak/no certificate validation, expired
  certs, hostname mismatch, legacy protocol/cipher exposure.
- `AUTH` mechanisms before TLS, especially `PLAIN`/`LOGIN` advertised pre-TLS.
- `VRFY`, `EXPN`, `ETRN`, `TURN`, `XCLIENT`, or internal hostnames in banners.
- Microsoft/Exchange NTLM info disclosure from `smtp-ntlm-info` if NTLM is offered.
- Gateway/origin mismatch: public MX points to SEG, but origin SMTP is directly
  reachable and accepts inbound traffic.
## Phase 3 — POP3 and IMAP Capabilities / TLS
POP3 and IMAP are mailbox-access services. Treat them as authentication surfaces
and potential sensitive-data repositories; unauthenticated testing should stop at
banner and capability metadata.
```bash
# POP3 banner and capabilities
printf 'CAPA\r\nQUIT\r\n' | nc -nv <TARGET> 110 \
  | tee mail-enum/pop3/<TARGET>_110_capa.txt
openssl s_client -connect <TARGET>:995 -servername <FQDN> -crlf -quiet </dev/null \
  | tee mail-enum/tls/<TARGET>_995_pop3s.txt
# IMAP banner and capabilities
printf 'a001 CAPABILITY\r\na002 LOGOUT\r\n' | nc -nv <TARGET> 143 \
  | tee mail-enum/imap/<TARGET>_143_capability.txt
openssl s_client -connect <TARGET>:993 -servername <FQDN> -crlf -quiet </dev/null \
  | tee mail-enum/tls/<TARGET>_993_imaps.txt
# STARTTLS where supported
openssl s_client -starttls pop3 -connect <TARGET>:110 -servername <FQDN> \
  </dev/null 2>&1 | tee mail-enum/tls/<TARGET>_110_starttls.txt
openssl s_client -starttls imap -connect <TARGET>:143 -servername <FQDN> \
  </dev/null 2>&1 | tee mail-enum/tls/<TARGET>_143_starttls.txt
```
Capability review:
- POP3: `CAPA`, `STLS`, `SASL`, `USER`, `UIDL`, `TOP`, implementation banner.
- IMAP: `CAPABILITY`, `STARTTLS`, `AUTH=`, `LOGINDISABLED`, `IDLE`, vendor tokens.
- Flag cleartext login accepted on 110/143 without STARTTLS, or `LOGINDISABLED`
  absent when TLS is not active.
- Record NTLM capability/info disclosure, but do not attempt credential capture or
  downgrade attacks without explicit authorization.
## Phase 4 — Safe Open Relay Checks
Open relay validation must avoid message delivery. The goal is to show whether
the server accepts a sender/recipient combination it should reject. Prefer NSE and
`swaks` transcripts ending before `DATA`.
```bash
# NSE named relay script; review verbose output for test combinations
nmap -sV -n -Pn -p 25,587 --script smtp-open-relay \
  --script-args smtp-open-relay.domain=<CLIENT_DOMAIN> \
  -oA mail-enum/nmap/smtp_open_relay <TARGET>
# Manual non-delivery proof: stop after RCPT; do not send DATA
swaks --server <TARGET> --port 25 \
  --from external-probe@example.invalid \
  --to external-sink@example.net \
  --quit-after RCPT --timeout 10 \
  | tee mail-enum/relay/<TARGET>_external_to_external_rcpt.txt
# If internal recipient acceptance is expected, compare with external relay case
swaks --server <TARGET> --port 25 \
  --from external-probe@example.invalid \
  --to <TESTER_INTERNAL>@<CLIENT_DOMAIN> \
  --quit-after RCPT --timeout 10 \
  | tee mail-enum/relay/<TARGET>_external_to_internal_rcpt.txt
```
Interpretation:
- `250` at `RCPT TO` for external-to-external is a relay indicator, but some MTAs
  accept then bounce later. Report as “accepted relay candidate” unless delivery
  is explicitly approved and observed to a controlled sink.
- `550/551/553/554 relay denied` is normal for external relay attempts.
- Never test with real third-party domains you do not control. `example.invalid`
  is safe for MAIL FROM but a deliverable sink must be client-approved if delivery
  proof is requested.
- Do not send phishing bodies, links, attachments, malware simulators, or EICAR as
  part of this skill. Route approved phishing simulations to a separate campaign
  plan with legal/HR/comms approval.
## Phase 5 — User Enumeration Boundaries
VRFY, EXPN, and RCPT behavior can disclose valid users, groups, aliases, or local
accounts. Run a tiny canary first, then stop unless the RoE approves a bounded
wordlist, rate, and account-lockout plan.
```bash
# Single-user manual checks; compare one known-valid and one random invalid if approved
printf 'EHLO probe.local\r\nVRFY <USER>\r\nVRFY definitely-not-a-user-$(date +%s)\r\nQUIT\r\n' \
  | nc -nv <TARGET> 25 | tee mail-enum/smtp/<TARGET>_vrfy_canary.txt
printf 'EHLO probe.local\r\nEXPN <ALIAS_OR_LIST>\r\nQUIT\r\n' \
  | nc -nv <TARGET> 25 | tee mail-enum/smtp/<TARGET>_expn_canary.txt
# Bounded smtp-user-enum only with explicit authorization and small approved list
smtp-user-enum -M VRFY -U approved-users.txt -t <TARGET> -w 20 \
  | tee mail-enum/smtp/<TARGET>_smtp_user_enum_vrfy.txt
smtp-user-enum -M RCPT -U approved-users.txt -D <CLIENT_DOMAIN> -t <TARGET> -w 20 \
  | tee mail-enum/smtp/<TARGET>_smtp_user_enum_rcpt.txt
```
Boundaries:
- Do not transform enumeration results into password spraying in this skill.
- Use low rates and small lists; mail systems may greylist, tarp it, or alert.
- Treat distribution list expansion (`EXPN`) as sensitive organizational data.
- Report response-code differentials, timing side channels, or catch-all behavior
  carefully; catch-all domains may make RCPT enumeration inconclusive.
## Phase 6 — Mailbox Authentication Proof With Provided Credentials
Only use credentials explicitly provided for mail testing. Proof should establish
that authentication works and what service is exposed, not harvest email.
```bash
# Store secrets outside shell history when possible
read -rsp 'Mail password: ' MAIL_PASS; echo
export MAIL_USER='<USER>' MAIL_PASS
# POP3S proof: auth + status/count only; no RETR, no DELE
curl -vk --user "$MAIL_USER:$MAIL_PASS" 'pop3s://<TARGET>/' \
  2>&1 | tee mail-enum/auth/<TARGET>_pop3s_auth_stat.txt
# IMAPS proof: list mailboxes or INBOX status only; no body fetch
curl -vk --user "$MAIL_USER:$MAIL_PASS" 'imaps://<TARGET>/' \
  2>&1 | tee mail-enum/auth/<TARGET>_imaps_list_mailboxes.txt
curl -vk --user "$MAIL_USER:$MAIL_PASS" 'imaps://<TARGET>/INBOX' \
  -X 'STATUS INBOX (MESSAGES UNSEEN RECENT)' \
  2>&1 | tee mail-enum/auth/<TARGET>_imaps_inbox_status.txt
unset MAIL_PASS
```
Post-auth stop conditions:
- Successful login to a real user mailbox, shared mailbox, or privileged mailbox.
- Any visible subject/sender lines from real mail unless the account is a tester
  mailbox created for the engagement.
- Ability to send as another user, create rules/forwarders, delete mail, or access
  administrative mail controls. Gate these before continuing.
## Phase 7 — Reporting and Handoff
Create concise findings from behavior, not from every open port. Separate mail
transport posture, mailbox access posture, enumeration, and relay risk.
```bash
cat > mail-enum/evidence/mail-findings.csv <<'EOF'
host,port,service,condition,evidence,impact,status
<TARGET>,25,SMTP,STARTTLS absent,mail-enum/smtp/<TARGET>_25_ehlo.txt,cleartext transport risk,review
<TARGET>,25,SMTP,VRFY differentiates valid users,mail-enum/smtp/<TARGET>_vrfy_canary.txt,user enumeration,review
<TARGET>,110,POP3,cleartext USER/PASS offered,mail-enum/pop3/<TARGET>_110_capa.txt,credential exposure risk,review
EOF
find mail-enum -type f \( -name '*.txt' -o -name '*.nmap' -o -name '*.csv' \) \
  ! -path '*/auth/*' -print | sort > mail-enum/evidence/artifact-index.txt
```
Quality bar:
- Include exact SMTP/POP3/IMAP response codes and capability lines.
- For TLS findings, include certificate subject/SAN, validity, protocol/cipher, and
  whether STARTTLS or implicit TLS was tested.
- For relay, state whether proof stopped at `RCPT` or included approved delivery.
- For mailbox auth, report only login success/failure and metadata; keep auth
  transcripts with credentials redacted and segregated.
## MITRE ATT&CK Mapping
| Technique | ATT&CK ID |
|-----------|-----------|
| Network Service Discovery | T1046 |
| Remote System Discovery | T1018 |
| Software Discovery | T1518 |
| Email Collection | T1114 |
| Email Collection: Local Email Collection | T1114.001 |
| Phishing | T1566 |
| Valid Accounts | T1078 |
| Active Scanning: Vulnerability Scanning | T1595.002 |
## Pitfalls
1. **Accidentally sending mail.** `DATA` plus `.` queues a message; use `--quit-after RCPT` for relay proof.
2. **Calling RCPT acceptance an open relay too early.** Some MTAs accept then bounce; label non-delivery proof accurately.
3. **Testing third-party recipients.** Relay checks must use approved domains and sinks, never arbitrary Internet victims.
4. **Ignoring submission ports.** Port 587 may expose weak auth/TLS even when port 25 is hardened.
5. **Missing implicit vs STARTTLS modes.** 465/993/995 use implicit TLS; 25/110/143/587 often upgrade with STARTTLS/STLS.
6. **Reading mail to prove access.** Counts, mailbox names, and tester headers are enough unless content review is approved.
7. **Treating catch-all as valid-user proof.** RCPT `250` for all addresses can hide enumeration or produce false positives.
8. **Running brute-force tools from examples.** Hydra, spraying, and password reuse checks require explicit authorization and belong elsewhere.
9. **Forgetting gateways.** A SEG MX may be secure while direct origin SMTP remains reachable and under-protected.
10. **Leaking secrets in transcripts.** SMTP AUTH, IMAP LOGIN, and POP3 PASS lines must be redacted.
## OPSEC Notes
- **Noise:** EHLO, STARTTLS, VRFY, EXPN, RCPT, AUTH, CAPA, and IMAP CAPABILITY are logged by MTAs/mailbox servers.
- **Rate:** mail servers often tarp it, greylist, or temporarily block noisy sources; keep probes targeted and slow.
- **Content:** do not send links, attachments, payloads, EICAR, or lure text unless the engagement specifically includes phishing simulation.
- **Credentials:** never spray. Use only provided accounts against approved services; avoid putting passwords in shell history.
- **Privacy:** mailbox contents, subject lines, sender names, and distribution-list membership may be personal or sensitive data.
- **Infrastructure:** using an external callback or sink mailbox can leave client data outside approved storage; get approval first.
- **Cleanup:** remove temporary environment variables and segregate auth artifacts from general evidence bundles.
## Detection Note (Blue Team)
Defenders see this workflow as a sequence of mail service discovery followed by
protocol-specific probes: Nmap `smtp-commands`, `smtp-open-relay`, `pop3-capabilities`,
`imap-capabilities`, manual `EHLO`, `STARTTLS`, `CAPA`, `IMAP CAPABILITY`, and
occasional `VRFY`/`EXPN`/`RCPT TO` differentials. High-fidelity detections include
one source issuing many invalid `RCPT TO` commands, `VRFY`/`EXPN` against multiple
names, relay-like external sender plus external recipient attempts, clear failed
POP3/IMAP logins, and STARTTLS downgrade or plaintext authentication attempts.
Useful telemetry includes MTA logs, Exchange/Postfix/Sendmail/Exim logs, mailbox
server auth logs, TLS termination logs, SEG logs, DNS/MX change monitoring, Zeek
SMTP/IMAP/POP3 analyzers, NetFlow, EDR network events, and SIEM correlation of
mail probes shortly after port scans.
## Sources
- `/root/knowledge-base/kb-normalized-hermes/catalog-network.md` — network service skill grouping and safety posture.
- `/root/knowledge-base/kb-normalized/hacktricks/hacktricks/src/network-services-pentesting/pentesting-smtp/README.md` — SMTP ports, EHLO/STARTTLS, VRFY/EXPN/RCPT, smtp-user-enum, open relay notes.
- `/root/knowledge-base/kb-normalized/hacktricks/hacktricks/src/network-services-pentesting/pentesting-smtp/smtp-commands.md` — SMTP command semantics.
- `/root/knowledge-base/kb-normalized/hacktricks/hacktricks/src/network-services-pentesting/pentesting-pop.md` — POP3 ports, CAPA, POP commands, NTLM info script.
- `/root/knowledge-base/kb-normalized/hacktricks/hacktricks/src/network-services-pentesting/pentesting-imap.md` — IMAP ports, CAPABILITY, LOGIN/LIST/STATUS commands, NTLM info script.
- `/root/knowledge-base/kb-normalized/penetration-testing-handbook/Phase Two Exploitation/Attacking Common Services/-p 25 SMTP.md` — smtp-open-relay NSE and smtp-user-enum workflow cautions.
