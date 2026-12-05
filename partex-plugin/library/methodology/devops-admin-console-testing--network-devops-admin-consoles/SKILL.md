---
name: network-devops-admin-consoles
description: >
  DevOps and admin-console network exposure testing for authorized assessments:
  Jenkins, Git, SVN, Artifactory, Grafana, Kibana, Splunk, Tiller/Helm, Hadoop,
  exposed repositories, dashboards, API tokens, config disclosure, safe UI/API
  proof, evidence, and exploit-gating.
  Triggers: Jenkins, Git, exposed git, SVN, Subversion, Artifactory, Grafana, Kibana, Splunk, Tiller, Helm, Hadoop, admin console, DevOps dashboard, CI/CD console, exposed secrets.
version: 1.0.0
action_class: active_recon
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---

# DevOps and Admin Consoles

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**


## Philosophy

Admin consoles are force multipliers: one exposed dashboard can become code
execution, secret disclosure, deployment takeover, or lateral movement. The goal
is not to click every button; it is to prove exposure, permissions, and impact
with the smallest safe read-only action. Treat tokens, build logs, job configs,
SCM contents, and dashboards as sensitive data; redact aggressively.

## Phase 1 — Fingerprint consoles and route safely

```bash
nmap -sV -sC -p 3000,5601,8080,8081,8089,8090,9000,50070,44134 <target> -oA nmap-devops
httpx -title -tech-detect -status-code -ports 3000,5601,8080,8081,8089,8090,9000,50070,44134 -l hosts.txt
curl -k -I https://<target>:8080/
```

Common routing:
- Jenkins: `8080`, `/login`, `X-Jenkins` header.
- Grafana: `3000`, `/login`, `/api/health`.
- Kibana: `5601`, `/api/status`.
- Splunkd: `8089`; Splunk Web often `8000`.
- Artifactory/Nexus: `8081`, repository paths.
- Hadoop/YARN/HDFS UIs: `50070`, `8088`, `9870`.
- Tiller/Helm: `44134`.
- Git/SVN: `.git/`, `/.svn/`, `3690`, Git HTTP.

## Phase 2 — Jenkins

```bash
curl -k -s https://<target>:8080/api/json | jq '{mode,nodeDescription,numExecutors}'
curl -k -s https://<target>:8080/securityRealm/ | head
curl -k -u '<user>:<token>' https://<target>:8080/whoAmI/api/json | jq .
```

Safe proof:
- identify version/header;
- prove anonymous read if `/api/json` exposes jobs;
- with approved creds, show role and one redacted job name;
- do not trigger builds, read full console logs, dump credentials, or run script
  console without a hard gate.

## Phase 3 — Git and SVN exposure

```bash
curl -k -I https://<target>/.git/HEAD
curl -k -s https://<target>/.git/config | sed -n '1,20p'
curl -k -I https://<target>/.svn/entries
svn info svn://<target>/ 2>&1 | head
```

If `.git` is exposed, prove with `HEAD` and redacted config only. Full repository
reconstruction can expose secrets; gate it and store output securely.

## Phase 4 — Artifactory / repository managers

```bash
curl -k -s https://<target>:8081/artifactory/api/system/ping
curl -k -s https://<target>:8081/artifactory/api/repositories | jq '.[].key' | head
curl -k -u '<user>:<pass>' https://<target>:8081/artifactory/api/security/users/<user> | jq .
```

Do not download private packages, enumerate all artifacts, or test deploy rights
unless explicitly authorized.

## Phase 5 — Grafana and Kibana

```bash
curl -k -s https://<target>:3000/api/health | jq .
curl -k -s https://<target>:3000/api/frontend/settings | jq '.buildInfo'
curl -k -s https://<target>:5601/api/status | jq '.status.overall'
```

Safe proof:
- version/build info;
- anonymous dashboard names only if visible;
- data-source names redacted;
- no query execution against production indices without approval.

## Phase 6 — Splunk

```bash
curl -k -s https://<target>:8089/services/server/info?output_mode=json | jq .
curl -k -u '<user>:<pass>' https://<target>:8089/services/authentication/current-context?output_mode=json | jq .
```

Do not run broad searches, install apps, or upload scripted inputs without a hard
gate. Splunk often contains credentials, endpoint logs, and sensitive telemetry.

## Phase 7 — Tiller/Helm and Hadoop

```bash
nmap -sV -p 44134 <target>
curl -s http://<target>:50070/ | head
curl -s http://<target>:8088/ws/v1/cluster/info | jq .
```

For Kubernetes/Tiller, do not deploy charts or modify releases by default. For
Hadoop/YARN/HDFS, do not submit jobs, browse datasets, or download files unless
explicitly scoped.

## Phase 8 — Evidence model

Capture:
- console name, version, URL, port, TLS state;
- anonymous/guest/authenticated posture;
- role or permission proof with redacted identity;
- minimal object names only;
- sensitive artifacts not collected unless approved.

## Phase 9 — Route findings to the right follow-up skill

Use this skill to prove console exposure and permission boundaries. Then route:

- Jenkins script console, build-step command execution, plugin upload, or agent
  abuse → hard gate, then post-exploitation or web command-injection workflow.
- Exposed `.git`/`.svn` source recovery → gate repository reconstruction and
  secret handling; route discovered web bugs to web skills.
- Grafana/Kibana/Splunk query access → treat broad searches as data access and
  gate before running production queries.
- Tiller/Helm/Kubernetes deployment changes → cloud/Kubernetes skill later, with
  hard gate before mutating releases.
- Hadoop/YARN job submission → hard gate; job submission is code execution.
- Repository-manager upload/delete permissions → prove with role metadata, not
  artifact mutation.
- Exposed dashboards with business data → capture dashboard names/counts only,
  not screenshots of sensitive panels unless approved.
- Any action that changes CI/CD state, cluster state, or index contents is a
  future practical-v1 hard-gate candidate.

## Phase 10 — Source notes for future maintainers

Primary corpus areas used for this skill are the normalized HackTricks
`network-services-pentesting/pentesting-web/` console docs, CI/CD security notes,
and the network methodology catalog. Keep this skill at the service-exposure
layer; do not turn it into a full Jenkins/GitHub/Kubernetes/cloud exploitation
playbook.

## MITRE ATT&CK Mapping

| Technique | ID | Notes |
|---|---:|---|
| Network Service Discovery | T1046 | Identify exposed consoles |
| Valid Accounts | T1078 | Approved login/token proof |
| Cloud Service Dashboard | T1538 | Console/dashboard exposure analogue |
| Data from Information Repositories | T1213 | Jobs/repos/dashboards may expose secrets |
| Software Deployment Tools | T1072 | CI/CD and admin tools as execution paths |

## Pitfalls

1. **Clicking build/run buttons.** Treat execution features as hard-gated.
2. **Dumping secrets as proof.** Redacted metadata is enough unless scoped.
3. **Confusing web vulns with console exposure.** Route app vulns to web skills.
4. **Ignoring read-only impact.** Build logs and dashboards can contain secrets.
5. **Testing default creds broadly.** Use only approved low-rate/default checks.

## OPSEC Notes

Consoles log UI/API access, usernames, API tokens, job views, search queries,
repository downloads, and source IPs. Use a named assessment account where
possible. Avoid long-running queries and do not leave sessions, tokens, jobs,
charts, apps, or artifacts behind.

## Detection Note (Blue Team)

Monitor anonymous access to CI/CD APIs, `.git`/`.svn` paths, Grafana/Kibana API
calls, Splunk management endpoints, Tiller ports, repository listing, unexpected
job configuration reads, admin-console logins from scanner IPs, and failed/default
credential attempts.
