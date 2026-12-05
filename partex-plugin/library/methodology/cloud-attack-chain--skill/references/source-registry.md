# Source Registry — Audit-Proof Attribution Index

Every claim in skycenter traces to a source. This registry provides:
- Unique ID for each source
- Confidence classification
- Validation type
- Which attack paths / findings cite this source

## Confidence Levels

| Level | Definition | Requirement |
|---|---|---|
| **Verified** | Official vendor documentation, patched CVE with advisory, or independently confirmed incident | Official source OR (research + independent confirmation) — minimum 2 strong sources |
| **Research** | Published security research, vendor-acknowledged but single-source | Single research org finding, OR multiple community sources corroborating |
| **Community** | Community-documented techniques, single researcher writeup | Single community source without independent validation |
| **Inferred** | Logical extrapolation from documented capabilities, untested combinations | No direct source — derived from combining documented permissions |

**Important:** A claim backed by 1 official + 1 community source = **Research**, not Verified.
Verified requires either official documentation alone OR official + independent research confirmation.

## Source Weight Tiers

Not all sources carry equal authority. When sources conflict, higher tier wins:

| Tier | Sources | Weight |
|---|---|---|
| **Tier 1 — Vendor** | AWS/GCP/Azure official docs, MSRC, Google Security Bulletins, NVD CVEs | Authoritative. If vendor says it's fixed, it's fixed (for new deployments). |
| **Tier 2 — Top Research** | Wiz, Datadog, Tenable, Rhino Security, SpecterOps, Unit 42, Mandiant, Orca, CyberArk, Semperis | High trust. Findings typically vendor-confirmed. POC code usually available. |
| **Tier 3 — Research** | NetSPI, Bishop Fox, Praetorian, Mitiga, Red Canary, Vectra AI, XM Cyber, Hunters | Solid research. May lack vendor confirmation for "working as intended" findings. |
| **Tier 4 — Community** | HackTricks, HackingThe.Cloud, GitLab Red Team, individual researchers, blog posts | Generally accurate but verify before treating as fact. May lag behind patches. |

**Conflict resolution:** If Tier 4 says "vulnerable" but Tier 1 says "patched" → check patch date
and scope. If Tier 2 says "working as intended" and vendor confirms → the risk is real even if
vendor won't call it a vulnerability (e.g., Dataflow Rider, Vertex AI Agent Engine).

## Validation Types

| Type | Definition |
|---|---|
| **Real-world observed** | Documented in actual breach / incident report |
| **Vendor-confirmed** | Vendor acknowledged and patched (CVE, security bulletin) |
| **Lab-validated** | Reproduced in controlled environment (research lab, CTF, POC) |
| **Tool-implemented** | Exploit script exists in public tool (Pacu, gcpwn, Stratus Red Team) |
| **Theoretical** | Logically possible based on documented permissions but not publicly demonstrated |

---

## AWS Sources

| ID | Source | Type | Confidence | Validation | Covers |
|---|---|---|---|---|---|
| SR-A01 | AWS IAM Documentation | Official | Verified | Vendor docs | IAM permissions, PassRole, trust policies, SCPs, RCPs |
| SR-A02 | Rhino Security Labs — AWS IAM Privesc (Spencer Gietzen, 2020) | Research | Research | Lab-validated, Tool-implemented (Pacu) | Paths 1-22 (original IAM privesc research) |
| SR-A03 | HackingThe.Cloud (Nick Frichette) | Community | Community | Lab-validated | Paths 43-48 (GitLab OIDC, whoAMI, Cognito, Roles Anywhere) |
| SR-A04 | Wiz Research — EKS Pod Identity (2025) | Research | Research | Vendor-confirmed | Path 41 (EKS Pod Identity interception) |
| SR-A05 | Wiz Research — CodeBreach (2025-2026) | Research | Research | Vendor-confirmed, Real-world observed | Path 42 (CodeBuild supply chain) |
| SR-A06 | Wiz Research — ECScape (Black Hat 2025) | Research | Research | Vendor-confirmed | Path 40 (ECS cross-task credential theft) |
| SR-A07 | Wiz Research — IngressNightmare CVE-2025-1974 | Research | Verified | Vendor-confirmed, CVE | IngressNightmare K8s RCE |
| SR-A08 | Capital One Breach Report (2019) | Incident | Verified | Real-world observed | IMDS → S3 chain, Capital One breach |
| SR-A09 | Datadog — Stratus Red Team | Tool | Research | Tool-implemented | Adversary emulation techniques |
| SR-A10 | Datadog — pathfinding.cloud | Research | Research | Lab-validated | IAM escalation library |
| SR-A11 | Bishop Fox — CloudFox, Bad Pods | Research | Research | Lab-validated, Tool-implemented | K8s pod escalation, cloud enumeration |
| SR-A12 | AWS Organizations Documentation | Official | Verified | Vendor docs | Paths 49-52 (Organizations API) |
| SR-A13 | AWS SSO/Identity Center Documentation | Official | Verified | Vendor docs | Paths 53-55 (SSO paths) |
| SR-A14 | AWS Bedrock Documentation | Official | Verified | Vendor docs | Paths 56-58 (Bedrock/GenAI) |
| SR-A15 | SolarWinds/SUNBURST Incident Reports (2020) | Incident | Verified | Real-world observed | Golden SAML, supply chain |
| SR-A16 | Midnight Blizzard → Microsoft Report (2024) | Incident | Verified | Real-world observed | OAuth cross-tenant trust abuse |
| SR-A17 | Uber Breach Report (2016/2022) | Incident | Verified | Real-world observed | Hardcoded credentials → S3 |
| SR-A18 | Trend Micro — S3 Ransomware Taxonomy (2025) | Research | Research | Lab-validated | 5 S3 ransomware variants |
| SR-A19 | Halcyon — Codefinger (Jan 2025) | Incident | Verified | Real-world observed | SSE-C ransomware |

## Azure Sources

| ID | Source | Type | Confidence | Validation | Covers |
|---|---|---|---|---|---|
| SR-B01 | Microsoft MSRC / Entra ID Documentation | Official | Verified | Vendor docs | RBAC, PIM, Conditional Access, Entra ID |
| SR-B02 | SpecterOps — Azure SP Abuse | Research | Research | Lab-validated, Tool-implemented (AzureHound) | Service Principal escalation chains |
| SR-B03 | Semperis — UnOAuthorized (Black Hat 2024) | Research | Research | Vendor-confirmed | First-party app exploitation |
| SR-B04 | Datadog — I SPy (2025) | Research | Research | Vendor-confirmed | First-party app exploitation |
| SR-B05 | Praetorian — Managed Identity Escalation | Research | Research | Lab-validated | 4 MI escalation methods |
| SR-B06 | Dirk-jan Mollema — ROADtools, Actor Token | Research | Research | Lab-validated, Tool-implemented | Entra ID, TAP abuse |
| SR-B07 | NetSPI — MicroBurst, Automation Account | Research | Research | Lab-validated, Tool-implemented | Azure toolkit, MI escalation |
| SR-B08 | Semperis — nOAuth (2023) | Research | Research | Vendor-confirmed | Email claim-based OAuth bypass |
| SR-B09 | Microsoft — Azure Threat Research Matrix | Official | Verified | Vendor docs | MITRE-aligned Azure attack matrix |
| SR-B10 | BlueBleed / SOCRadar (Oct 2022) | Incident | Verified | Real-world observed | Azure Blob public exposure |
| SR-B11 | XINTRA — Cross-Tenant Sync Abuse | Research | Community | Lab-validated | Cross-tenant synchronization |
| SR-B12 | CVE-2025-53767 — Azure OpenAI SSRF | CVE | Verified | Vendor-confirmed, CVE | Azure OpenAI IMDS cross-tenant |

## GCP Sources

| ID | Source | Type | Confidence | Validation | Covers |
|---|---|---|---|---|---|
| SR-C01 | Google Cloud IAM Documentation | Official | Verified | Vendor docs | IAM permissions, SA, actAs, org policies |
| SR-C02 | Rhino Security Labs — GCP IAM Privesc (Gietzen, 2020) | Research | Research | Lab-validated, Tool-implemented | Paths 1-15 (original GCP privesc) |
| SR-C03 | Tenable — ConfusedFunction TRA-2024-20 (Liv Matan) | Research | Research | Vendor-confirmed | Path 23 (Jenga class) |
| SR-C04 | Tenable — ConfusedComposer TRA-2025-03 (Liv Matan) | Research | Research | Vendor-confirmed | Path 24 (Jenga class) |
| SR-C05 | Tenable — ImageRunner TRA-2025-04 (Liv Matan) | Research | Research | Vendor-confirmed | Path 25 (Jenga class) |
| SR-C06 | Tenable — CloudImposer (Aug 2024) | Research | Research | Vendor-confirmed | Path 26 (dependency confusion) |
| SR-C07 | Unit 42 — ModeLeak (Nov 2024) | Research | Research | Vendor-confirmed | Path 27 (Vertex AI) |
| SR-C08 | XM Cyber — Vertex AI Agent Engine (2025) | Research | Research | Vendor response: "working as intended" | Paths 28-29 (Vertex AI) |
| SR-C09 | Mitiga — Tag-Based Escalation (DEF CON 2025) | Research | Research | Lab-validated | Path 20 tag-based, GCP exfil guide |
| SR-C10 | GitLab Red Team — Plundering GCP (Chris Moberly, 2020) | Research | Research | Lab-validated, Tool-implemented | Metadata SSH injection, enumeration |
| SR-C11 | Hunters — DeleFriend (Nov 2023) | Research | Research | Lab-validated, Tool-implemented | Path 34 (DWD exploitation) |
| SR-C12 | Dylan Ayrey — gcploit (DEF CON 28, 2020) | Research | Research | Lab-validated, Tool-implemented | GCP BFS privesc scanner |
| SR-C13 | Orca Security — Sys:All (Jan 2024) | Research | Research | Real-world observed | GKE RBAC misconfiguration |
| SR-C14 | Varonis — Dataflow Rider (2025) | Research | Research | Vendor response: "intended behavior" | Path 39 (Dataflow template poisoning) |
| SR-C15 | Red Canary — GCP SA Key Persistence (2025) | Research | Research | Lab-validated | SA key lifecycle risks |
| SR-C16 | Vectra AI / Kat Traxler — HMAC Key Research | Research | Research | Lab-validated | HMAC key unauditability |
| SR-C17 | Mitiga — GCS Forensic Indistinguishability | Research | Research | Lab-validated | GCS objects.get logging limitation |
| SR-C18 | Google Threat Horizons Reports (2021-2026) | Official | Verified | Real-world observed | GCP cryptomining stats, threat landscape |
| SR-C19 | NetSPI — gcpwn | Tool | Research | Tool-implemented | GCP pentest framework |
| SR-C20 | Praetorian — GCP SA Escalation Paths | Research | Research | Lab-validated | actAs-based escalation |
| SR-C21 | Orca Security — Dataproc Unauthenticated Access | Research | Research | Lab-validated | Dataproc YARN/HDFS exposure |

## Cross-Platform Sources

| ID | Source | Type | Confidence | Validation | Covers |
|---|---|---|---|---|---|
| SR-X01 | HackTricks Cloud (Carlos Polop) | Community | Community | Lab-validated | Multi-cloud per-service guides |
| SR-X02 | MITRE ATT&CK Cloud Matrix | Official | Verified | Industry standard | Technique classification |
| SR-X03 | CyberArk — Golden SAML Research | Research | Research | Lab-validated | SAML token-signing abuse |
| SR-X04 | Juan Berner — Cloud Shell Persistence | Research | Community | Lab-validated | GCP Cloud Shell backdoor |
| SR-X05 | Codecov Breach Report (2021) | Incident | Verified | Real-world observed | CI/CD credential theft |

---

## How Sources Map to Claims

When analyzing a configuration, each finding and attack path carries an implicit confidence level:

**Verified claims** (Tier 1 + Tier 2 corroboration): Documented by the cloud provider AND
independently confirmed by research. Or: patched CVE with advisory. Highest confidence.

**Research-backed claims** (Single Tier 2/3 source): Published by named security researchers,
often with POC code or disclosed-and-fixed vulnerabilities. High confidence but details may evolve.
A single Tier 2 source = Research confidence, not Verified (even if the source is excellent).

**Community-documented claims** (Tier 4 sources): Documented on HackTricks, HackingThe.Cloud,
or similar platforms. Generally accurate but may lack formal vendor acknowledgment. Always
cross-reference with vendor docs before rating higher.

**Inferred claims** (no specific SR): Logical combinations of documented permissions. Example:
"If you have `iam:PassRole` to role X and role X has `s3:*`, then you can access all S3 via Lambda."
This is inference from documented capabilities — not a specific vulnerability. The Toxic Combination
Engine primarily generates inferred claims by combining documented individual capabilities.

**In output:** When a claim is inferred rather than directly sourced, state it explicitly:
"This attack path combines documented capabilities (PassRole [SR-A02] + Lambda execution [SR-A01])
but the specific combination has not been publicly demonstrated in a breach. Confidence: Inferred."
Never present inferred claims with the same certainty tone as verified claims.