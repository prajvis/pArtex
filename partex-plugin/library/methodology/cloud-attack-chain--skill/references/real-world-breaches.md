# Real-World Breach Case Studies — Mapped to Misconfiguration Patterns

When analyzing a configuration, use this reference to find documented breaches caused by the SAME
misconfiguration pattern. This makes abstract risk concrete: "This config has the same weakness
that caused [breach] affecting [N] records with [M] financial impact."

## Table of Contents
1. [IMDS / Metadata Service Exploitation](#imds-breaches)
2. [Public Storage (S3/GCS/Blob)](#public-storage-breaches)
3. [Overpermissioned IAM / Wildcard Policies](#overperm-iam-breaches)
4. [Credential Exposure / Leaked Keys](#credential-exposure)
5. [Cross-Account / Cross-Tenant Trust Abuse](#cross-account-breaches)
6. [CI/CD Pipeline Compromise](#cicd-breaches)
7. [Identity & Federation Abuse](#identity-breaches)
8. [Container / Kubernetes Exploitation](#container-breaches)
9. [Logging & Detection Gaps](#logging-breaches)
10. [Cloud Ransomware](#cloud-ransomware)
11. [Serverless / Cloud Function Abuse](#serverless-breaches)
12. [DNS & Subdomain Takeover](#dns-breaches)

---

## IMDS / Metadata Service Exploitation

### Capital One Breach (2019)
- **Pattern**: SSRF → IMDSv1 → SA/role credential theft → S3 data exfil
- **Root cause**: WAF misconfiguration allowed SSRF on EC2 running with overpermissioned IAM role.
  IMDSv2 not enforced. Instance role had `s3:GetObject` + `s3:ListBucket` on sensitive data buckets.
- **Attack**: Paige Thompson exploited SSRF → hit `169.254.169.254` → stole IAM role credentials →
  enumerated S3 buckets → downloaded 106 million credit card applications and records
- **Impact**: 106M customers affected, ~$80M regulatory penalty, $190M+ settlement, CISO resignation
- **Timeline**: Initial access to exfil in hours. Undetected for months.
- **Lesson**: IMDSv2 enforcement + least-privilege IAM + network segmentation would have prevented entirely
- **Map to findings**: Any EC2/VM without IMDSv2 enforcement + broad IAM role + internet-facing

### F5 Labs IMDS Campaign (March 2025)
- **Pattern**: Automated large-scale SSRF scanning targeting IMDS endpoints
- **Attack**: 4-day campaign using common SSRF parameters (url, dest, file, redirect, target, uri)
  systematically targeting EC2 IMDS at scale
- **Impact**: Unknown number of successful compromises from mass scanning campaign
- **Lesson**: IMDS exploitation is now automated and commodity — not targeted, not sophisticated

### CVE-2025-53767 — Azure IMDS Cross-Tenant
- **Pattern**: SSRF → Azure IMDS → Managed Identity token → cross-tenant lateral movement
- **Attack**: SSRF in Azure OpenAI service exploited to retrieve MI tokens, then used for
  cross-tenant resource access
- **Impact**: CVSS 10.0. Cross-tenant boundary violation.
- **Map to findings**: Any Azure resource with Managed Identity + SSRF-susceptible application

---

## Public Storage (S3/GCS/Blob)

### Twitch Source Code Leak (2021)
- **Pattern**: Misconfigured server/storage access controls
- **Attack**: Entire Twitch source code, internal tools, creator payment data exfiltrated
- **Impact**: 125GB of data including source code, payment records for streamers, internal security tools
- **Lesson**: Storage access controls must be audited continuously, not set-and-forget

### Uber S3 Data Exposure (2016)
- **Pattern**: Hardcoded AWS keys in GitHub repo → S3 access → 57M records
- **Root cause**: Developers committed AWS access keys to a public GitHub repository.
  Keys had access to S3 buckets containing rider and driver data.
- **Attack**: Attackers found keys in GitHub → accessed S3 → downloaded 57M rider/driver records.
  Uber paid $100K ransom to attackers and concealed breach for a year.
- **Impact**: 57M records, $148M settlement, CISO criminal prosecution
- **Map to findings**: Any hardcoded credentials in code/templates + broad S3/GCS/Blob access

### Booz Allen Hamilton S3 Exposure (2017)
- **Pattern**: Public S3 bucket containing classified defense data
- **Impact**: 60,000+ classified DoD files publicly accessible. Top Secret/SCI clearance data exposed.
- **Lesson**: S3 bucket ACLs defaulted to public. No bucket policy enforcement.

### LA Times Cryptomining via Public S3 (2018)
- **Pattern**: Writable public S3 bucket hosting website assets
- **Attack**: Attackers found public-writable S3 bucket → injected cryptomining JavaScript →
  every LA Times visitor mined cryptocurrency for attackers
- **Impact**: Reputation damage, visitor compute resources stolen
- **Map to findings**: `s3:PutObject` / `storage.objects.create` granted to broad principals on
  buckets serving web content

### Numerous GCS Public Bucket Exposures
- **Pattern**: `allUsers` with storage roles on GCS buckets
- Multiple documented cases of patient health records, financial data, and PII exposed
  through misconfigured GCS bucket permissions
- **Map to findings**: Any `allUsers` or `allAuthenticatedUsers` binding on storage roles

### BlueBleed — Microsoft Azure Blob Storage Exposure (October 2022)
- **Pattern**: Misconfigured Azure Blob Storage → public unauthenticated access to massive B2B dataset
- **Root cause**: Microsoft's own Azure Blob Storage endpoint was misconfigured, leaving it publicly
  accessible without authentication. The bucket was publicly indexed and appeared in search engines
  (including GrayHatWarfare) for months before discovery.
- **Discovery**: SOCRadar's Cloud Security Module detected the open bucket on September 24, 2022.
  Six large public buckets found in total, collectively dubbed "BlueBleed."
- **Exposed data**: 2.4TB of Microsoft customer data spanning 2017–August 2022. Included 335,000+
  emails, 133,000+ projects, 548,000+ exposed users from 65,000+ entities across 111 countries.
  Data contained Proof-of-Execution (PoE) and Statement of Work (SoW) documents, customer PII
  (names, emails, phone numbers, company names), product orders, project details, email attachments,
  and documents potentially revealing intellectual property. Some exposed emails were from US .gov
  domains discussing O365 projects and financial details.
- **Impact**: One of the largest B2B data leaks in history. Microsoft disputed SOCRadar's scope
  claims as "greatly exaggerated" but confirmed the misconfiguration and notified affected customers.
  Kevin Beaumont noted Microsoft appeared more focused on criticizing SOCRadar's disclosure tool
  than addressing customer impact. Many organizations likely remained unaware of their exposure
  because Microsoft's notification was limited to M365 Message Center.
- **Response failures**: Microsoft did not proactively disclose the incident — only confirmed after
  SOCRadar published. Notification to customers started October 4 (10 days after discovery).
  Microsoft told some customers GDPR disclosure was unnecessary, which security researchers disputed.
- **Key insight**: This was **Microsoft's own infrastructure** misconfigured — not a customer error.
  If the world's largest cloud provider can misconfigure their own Blob Storage, any organization can.
  The incident also demonstrated that public bucket scanning (GrayHatWarfare, automated scanners)
  means any misconfigured storage is discovered within hours, not days.
- **Map to findings**: ANY public storage configuration (S3 `allUsers`, GCS `allUsers`, Azure Blob
  with public access enabled, Azure storage without private endpoint). Also maps to: missing storage
  access logging, delayed incident response, insufficient customer notification processes.

### Power Apps Portal Default Config Exposure (2021)
- **Pattern**: Microsoft Power Apps portals using default configurations exposed millions of records
- **Root cause**: Default settings in Power Apps portals left OData APIs publicly accessible
- **Impact**: 38 million records across 47 organizations exposed, including COVID vaccination data,
  employee SSNs from major corporations, and job applicant data
- **Lesson**: Default cloud configurations are often insecure. Explicit security review required.
- **Map to findings**: Default configurations, missing access controls on API endpoints

---

## Overpermissioned IAM / Wildcard Policies

### SolarWinds / SUNBURST (2020)
- **Pattern**: Compromised supply chain → overpermissioned service accounts → Golden SAML →
  full cloud access across multiple organizations
- **Root cause**: Malicious update in SolarWinds Orion → backdoor (SUNBURST) → access to AD FS →
  forged SAML tokens → Azure AD/M365 access as any user. Overpermissioned service accounts and
  lack of SA monitoring enabled lateral movement.
- **Impact**: 18,000+ organizations installed backdoor. US Treasury, Commerce, DHS, FireEye,
  Microsoft all confirmed compromised. Estimated $100B+ in remediation costs across all victims.
- **Timeline**: Backdoor active for 9+ months before detection by FireEye
- **Lesson**: Service account permissions must be minimal. Golden SAML is real. Supply chain is
  a first-class attack vector.
- **Map to findings**: Any service account/SA/SP with admin/owner/editor role at broad scope

### Tesla Kubernetes Cryptojacking (2018)
- **Pattern**: Exposed Kubernetes dashboard → no authentication → access to cloud credentials
- **Attack**: Kubernetes dashboard exposed to internet without auth → attackers accessed pod
  with AWS credentials → cryptomining on Tesla's AWS infrastructure
- **Impact**: Cloud resource theft, potential access to telemetry data
- **Map to findings**: Exposed management interfaces + service accounts with broad permissions

---

## Credential Exposure / Leaked Keys

### Samsung GitHub Key Leak (2019)
- **Pattern**: AWS keys committed to public GitLab/GitHub repositories
- **Attack**: Samsung developers committed private keys, AWS credentials, and source code
  to public repositories. Internal credentials for Samsung's SmartThings platform exposed.
- **Impact**: Access to internal AWS infrastructure, potential customer data exposure

### Codecov Supply Chain → Customer AWS Keys (2021)
- **Pattern**: CI/CD supply chain compromise → credential exfiltration
- **Attack**: Codecov bash uploader modified to exfiltrate environment variables from CI
  environments of all Codecov customers → AWS keys, Azure tokens, GCP SA keys harvested
- **Impact**: Hundreds of companies' cloud credentials stolen. HashiCorp, Twitch, and others
  confirmed affected.
- **Map to findings**: Any credential in environment variables, CI/CD configs, or repos

### CircleCI Breach (2023)
- **Pattern**: Stolen SSO session → internal systems → customer secret exfiltration
- **Attack**: Employee SSO session stolen via malware → accessed internal CircleCI systems →
  exfiltrated customer secrets and environment variables stored in CircleCI
- **Impact**: All customers advised to rotate ALL secrets stored in CircleCI immediately
- **Map to findings**: Cloud credentials stored in third-party CI/CD platforms

---

## Cross-Account / Cross-Tenant Trust Abuse

### Midnight Blizzard → Microsoft (January 2024)
- **Pattern**: Password spray on legacy tenant → OAuth app cross-tenant trust → email exfil
- **Root cause**: Legacy test tenant without MFA. OAuth application in test tenant had
  cross-tenant access to Microsoft corporate production tenant.
- **Attack**: APT29 password sprayed legacy test tenant (residential proxies → no IP detection) →
  compromised legacy OAuth app → created additional malicious OAuth apps in Microsoft corporate
  tenant → granted `full_access_as_app` to Exchange Online → exfiltrated senior leadership emails
- **Impact**: Microsoft senior leadership and security team emails exfiltrated by Russian SVR
- **Lesson**: Legacy test environments with OAuth cross-tenant access to production = critical risk.
  MFA must be enforced everywhere including test tenants.
- **Map to findings**: Cross-account/cross-tenant trust relationships, legacy OAuth apps,
  accounts without MFA

### Numerous AWS Cross-Account Role Chain Incidents
- **Pattern**: Overly permissive `sts:AssumeRole` trust policies allowing chain escalation
- Multiple documented pentests and incidents where Organization management account access
  led to full child account compromise via `OrganizationAccountAccessRole`
- **Map to findings**: `sts:AssumeRole` with `Resource: *`, cross-account trust without ExternalId

---

## CI/CD Pipeline Compromise

### Codecov (2021) — see Credential Exposure section

### tj-actions/changed-files GitHub Action Compromise (2025)
- **Pattern**: Trusted third-party GitHub Action compromised → customer CI/CD pipelines poisoned
- **Attack**: Widely-used GitHub Action compromised → malicious code injected → exfiltrated
  secrets from all repositories using the action
- **Impact**: Thousands of repositories potentially affected
- **Map to findings**: Third-party GitHub Actions without version pinning, OIDC trust without sub claim

### SolarWinds Build System (2020) — see SolarWinds above

### Event-Stream npm Package (2018)
- **Pattern**: Trusted open source package maintainer social engineered → malicious update
- **Impact**: Targeted cryptocurrency wallet theft via supply chain
- **Lesson**: Dependencies in build pipelines are attack surface

### whoAMI — AMI Name Confusion Attack (fwd:cloudsec 2025)
- **Pattern**: Attacker publishes AMI matching victim's internal naming convention → automation pulls
  wrong AMI → EC2 launches with attacker-controlled OS
- **Root cause**: When Terraform, launch templates, or scripts use AMI name filters (e.g., `name =
  "my-company-webserver-*"`) without specifying `owners`, AWS may return a community/public AMI that
  matches the name pattern. Attacker creates AMI with matching name → victim's automation selects it.
- **Attack**: Publish public AMI named `my-company-webserver-2025-03-15` → victim's `most_recent = true`
  filter selects attacker's AMI → EC2 launches with attacker's OS → full code execution with whatever
  instance role is attached. Attacker can include backdoor, credential stealer, or reverse shell in AMI.
- **Impact**: Demonstrated at fwd:cloudsec US 2025 by Seth Art (Bishop Fox). Large-scale attack surface
  because many organizations use name-based AMI selection in Terraform without owner filtering.
  Every EC2 launched from the poisoned AMI runs attacker code with the instance's IAM role.
- **Detection**: Monitor `ec2:RunInstances` events for AMI IDs not owned by your account. Compare
  AMI owner account IDs against known-good list.
- **Remediation**: Always specify `owners = ["self"]` or `owners = ["ACCOUNT_ID"]` in Terraform
  `aws_ami` data sources. Never rely solely on name matching.
- **Map to findings**: Terraform/CloudFormation/launch templates using AMI name filters without
  owner specification, CI/CD pipelines that dynamically select AMIs

---

## Identity & Federation Abuse

### SolarWinds Golden SAML (2020) — see SolarWinds above. The defining case.

### Entra ID Actor Token Vulnerability (2025)
- **Pattern**: Identity platform authentication bypass → any-user impersonation
- **Attack**: Flaw in Actor Token (on-behalf-of) handling → impersonate ANY user in ANY tenant
  including Global Administrators. Zero MFA, zero CA, zero alerts, zero logs.
- **Impact**: Any Entra ID tenant was vulnerable. Described as "the perfect crime in the cloud."
- **Map to findings**: Defense-in-depth gaps in identity configurations

### Okta Breach via Lapsus$ (2022)
- **Pattern**: Third-party support contractor compromise → identity platform access
- **Attack**: Lapsus$ compromised Sitel (Okta support contractor) → accessed Okta's internal
  support tools → could view/modify customer Okta tenants
- **Impact**: ~366 Okta customers potentially affected. Identity provider = single point of failure.
- **Map to findings**: Federated identity providers, third-party admin access

---

## Container / Kubernetes Exploitation

### Tesla K8s Dashboard (2018) — see Overpermissioned IAM section

### IngressNightmare — CVE-2025-1974 (2025)
- **Pattern**: Unauthenticated RCE in Kubernetes Ingress NGINX Controller
- **Attack**: No authentication required → RCE → access to ALL secrets across ALL namespaces
- **Impact**: 48% of cloud environments affected. Full cluster compromise.
- **Map to findings**: K8s ingress configurations, NGINX ingress controller versions

### Siloscape (2021)
- **Pattern**: First known malware targeting Windows containers → escape to K8s node
- **Attack**: SQL injection in containerized app → container escape via known Windows vuln →
  K8s node access → cluster compromise
- **Map to findings**: Privileged containers, Windows containers without security controls

### EKS Pod Identity Credential Interception (Wiz, 2025)
- **Pattern**: Pod Identity Agent unencrypted HTTP → credential sniffing
- **Attack**: Containers with `hostNetwork: true` sniff IAM credentials of other pods
- **Map to findings**: EKS Pod Identity configurations, pods with hostNetwork

---

## Logging & Detection Gaps

### Multiple Breaches With Delayed Detection
Common pattern across breaches: organizations without proper cloud logging detect breaches
months to years after initial compromise.
- Capital One: months of undetected exfiltration
- SolarWinds: 9+ months of undetected presence
- Midnight Blizzard: detected only after email exfil was noticed

### CloudTrail/Logging Manipulation in the Wild
- JavaGhost (2024-2025): Enabled all 13 disabled AWS regions to deploy resources where monitoring
  didn't exist. Used `GetFederationToken` to avoid standard authentication logging patterns.
- Multiple documented incidents of attackers using `PutEventSelectors` to silently disable
  CloudTrail management event logging while trail appears active.
- **Map to findings**: Missing CloudTrail multi-region, disabled Data Access logs (GCP),
  missing Azure Diagnostic Settings, no SIEM integration

---

## Cloud Ransomware

### Codefinger S3 SSE-C Ransomware (January 2025)
- **Pattern**: Stolen AWS keys → re-encrypt S3 with SSE-C (customer-provided key) → ransom demand
- **Attack**: Obtain AWS credentials → re-encrypt all S3 objects using SSE-C with attacker's key →
  AWS does NOT store the key (only irreversible HMAC) → set 7-day lifecycle deletion → ransom note
- **Impact**: Data permanently unrecoverable without paying ransom. No AWS-side recovery possible.
- **Rhino Security Labs**: Demonstrated encrypting 100GB (~2000 files) in under 2 minutes.
- **Map to findings**: Any credential with `s3:PutObject` + `s3:GetObject` on sensitive buckets

### Azure Blob Ransomware Campaigns (2025)
- **Pattern**: Stolen storage account keys → encrypt/delete blob data → ransom demand
- Microsoft Security Blog (October 2025) documented attack chains targeting Azure Blob Storage
- **Map to findings**: Storage accounts with shared key access enabled, broad blob data access

---

## Serverless / Cloud Function Abuse

### Denonia Cryptominer (2022)
- **Pattern**: First known malware specifically targeting AWS Lambda
- **Attack**: Custom Go-based cryptominer designed to run within Lambda execution environment,
  using DNS over HTTPS to communicate with mining pool to evade VPC network restrictions
- **Impact**: Financial damage from compute theft. Demonstrated Lambda as viable attack target.
- **Map to findings**: Lambda functions with broad permissions, no VPC configuration

### Cloud Function Admin → Project Takeover (R3d Buck3T, 2025)
- **Pattern**: Cloud Functions Admin role → rebind function SA → steal Owner token
- **Attack**: Enumerate SAs → find one with Owner → deploy function bound to Owner SA →
  exfiltrate token → full project takeover
- **Map to findings**: GCP Cloud Functions with admin-level SA, overpermissioned function SAs

---

## DNS & Subdomain Takeover

### Microsoft Subdomain Takeovers (Ongoing)
- **Pattern**: Dangling DNS records pointing to decommissioned Azure resources
- Multiple researchers have documented hundreds of Microsoft-owned subdomains vulnerable to takeover
  via unclaimed Azure resources (Web Apps, Cloud Services, Traffic Manager)
- **Impact**: Phishing from legitimate-looking Microsoft domains, cookie theft, credential harvesting
- **Map to findings**: CNAME records pointing to Azure/AWS/GCP services that no longer exist

### S3 Subdomain Takeover → Cookie Theft (Multiple)
- **Pattern**: CNAME to deleted S3 bucket → attacker claims bucket name → serves content on
  victim's domain → steal cookies set for parent domain
- **Map to findings**: DNS records pointing to S3 buckets that don't exist in the account

---

## GCP-Specific Incidents

### Sys:All — GKE RBAC Misconfiguration (Orca Security, Jan 2024)
- **Pattern**: `system:authenticated` RBAC group (all Google account holders) given overpermissive roles
- **Impact**: 250,000+ internet-exposed GKE clusters affected. A publicly traded company had immediate
  cluster-admin compromise possible from any Gmail account.
- **Root cause**: GKE's default `system:authenticated` bindings were too broad. GKE 1.28+ partially addressed.
- **Map to findings**: GKE clusters with `system:authenticated` in ClusterRoleBindings

### GCP Cryptomining Campaigns (Google Threat Horizons, 2021–2026)
- **Pattern**: Compromised GCP instances used for cryptocurrency mining
- **Impact**: 86% of compromised instances used for cryptomining. Miners deployed within 1 hour of
  instance creation. In H1 2024, 59% of intrusions were cryptomining-motivated.
- **Root cause**: Weak credentials (47%), misconfigurations (35%), software vulnerabilities (44.5% in H2 2025)
- **Map to findings**: Default SA with broad permissions, publicly exposed SSH, no MFA

### North Korean UNC4899 GCP Targeting (Google TAG / Mandiant, 2024–2025)
- **Pattern**: Cryptocurrency theft using Google Cloud CLI over anonymous VPN, Kubernetes container breakout
- **Attack**: Compromised developer → privileged K8s container → breakout → cloud API access via gcloud CLI
- **Impact**: QUIETVAULT (Nx NPM supply chain) → GitHub PAT theft → downstream cloud compromise
- **Map to findings**: K8s pods with excessive privileges, missing Workload Identity

### DeleFriend — Domain-Wide Delegation Exploitation (Hunters, Nov 2023)
- **Pattern**: DWD config bound to SA OAuth ID, not to specific keys → anyone with `iam.serviceAccountKeys.create`
  can exploit existing delegation
- **Impact**: Full Google Workspace takeover — impersonate any user, access Gmail, Drive, Admin SDK.
  DWD API calls logged under **victim's identity**, not the SA.
- **Map to findings**: Any SA with DWD enabled + any principal with `iam.serviceAccountKeys.create` on that SA

### ConfusedFunction Supply Chain (Tenable, July 2024)
- **Pattern**: Cloud Function creation triggers hidden Cloud Build instance with Editor-equivalent SA
- **Impact**: Dependency confusion → RCE as Cloud Build SA → Editor-level access to entire project.
  **Legacy instances (pre-June 2024) remain vulnerable.**
- **Map to findings**: Cloud Functions using default Cloud Build SA, pip/npm dependencies

---

## Pattern Quick-Reference for Analysis

Use this table to quickly find precedents when analyzing configs:

| Misconfiguration Pattern | Key Breach Precedent | Impact Scale |
|---|---|---|
| SSRF + IMDSv1/metadata without protection | Capital One (106M records, $80M) | Catastrophic |
| Public S3/GCS/Blob with sensitive data | BlueBleed/Microsoft (2.4TB, 65K entities, 111 countries) | Catastrophic |
| Public Azure Blob Storage misconfiguration | BlueBleed (335K emails, 548K users exposed) | Catastrophic |
| Hardcoded cloud credentials in code/CI | Uber (57M records, $148M), Codecov | Critical |
| Wildcard IAM / admin SA at broad scope | SolarWinds (18K orgs), Tesla K8s | Catastrophic |
| Cross-account/tenant trust misconfig | Midnight Blizzard → Microsoft | Critical |
| CI/CD pipeline without auth/pinning | tj-actions, Codecov, SolarWinds | Critical |
| Golden SAML / federation abuse | SolarWinds (US government agencies) | Catastrophic |
| Missing logging / detection gaps | Most major breaches (months undetected) | Force multiplier |
| Cloud storage ransomware | Codefinger SSE-C (permanent data loss) | Critical |
| K8s exposed dashboard/ingress | Tesla (2018), IngressNightmare (48%) | Critical |
| Service account with Editor/Owner | Multiple GCP incidents, Red Canary 2025 | High-Critical |
| allUsers/allAuthenticatedUsers bindings | BlueBleed, multiple GCS/S3 exposures | Critical |
| OAuth/SP with cross-tenant permissions | Midnight Blizzard → Microsoft | Critical |
| Container without network policy | EKS Pod Identity interception (Wiz) | High |
| Default cloud platform configurations | Power Apps (38M records, 47 orgs) | Critical |
| OIDC trust without sub claim validation | GitLab/GitHub/Terraform Cloud misconfigs (HtC) | Critical |
| Public RDS/Cloud SQL snapshots | HackingThe.Cloud public resource playbook | High |
| Cognito/identity pool self-signup misconfig | HackingThe.Cloud Cognito abuse | Medium-High |
| GKE system:authenticated RBAC over-permission | Sys:All (250K+ clusters, Orca 2024) | Critical |
| Domain-Wide Delegation + SA key creation | DeleFriend (full Workspace takeover, Hunters 2023) | Catastrophic |
| Cloud Function hidden Build SA (Jenga class) | ConfusedFunction (Tenable 2024, legacy still vulnerable) | Critical |
| Vertex AI custom jobs / reasoning engines | ModeLeak (Unit 42), Agent Engine (XM Cyber) | High |
| Tag-based IAM condition + tagUser permission | Tag Your Way In (Mitiga/DEF CON 2025) | High |
