# GCP Attack Paths Reference — Privilege Escalation, Lateral Movement, Persistence & Exfiltration

## Table of Contents
1. [IAM Privilege Escalation (20+ Paths)](#iam-privesc)
2. [Service Account Exploitation](#service-account-exploitation)
3. [Cross-Service Attack Chains](#cross-service-chains)
4. [Metadata Service Exploitation](#metadata-exploitation)
5. [Lateral Movement Techniques](#lateral-movement)
6. [Persistence Techniques](#persistence)
7. [Defense Evasion & Exfiltration](#evasion-exfil)
8. [GKE / Kubernetes Specific](#gke-specific)
9. [Google Workspace Pivoting](#workspace-pivoting)
10. [GCP Offensive Tools](#gcp-tools)

---

## IAM Privilege Escalation (20+ Paths)

Rhino Security Labs (Spencer Gietzen) documented the foundational GCP privesc paths. The community
has expanded this via HackingThe.Cloud, HackTricks, GitLab Red Team, Praetorian, and Mitiga research.

### Deployment Manager Escalation (Most Powerful Single Permission)

**deploymentmanager.deployments.create** — The single most dangerous GCP permission. Launches
deployments as `<project-number>@cloudservices.gserviceaccount.com` which has **Editor** by default.
One permission → full project Editor equivalent. Attack: create a Deployment Manager template that
provisions resources or modifies IAM bindings with Editor privileges.

### Direct IAM Policy Manipulation

**Path 1: resourcemanager.projects.setIamPolicy** — Directly modify the project IAM policy. Grant
self Owner role. Equivalent to AWS's full admin attach.

**Path 2: resourcemanager.organizations.setIamPolicy** — Same at org level → full organization control.

**Path 3: resourcemanager.folders.setIamPolicy** — Folder level → all projects under that folder.

### Service Account Key & Token Creation

**Path 4: iam.serviceAccountKeys.create** — Create a new key for any service account the principal
has this permission on. Downloaded key provides persistent authentication as that SA. GCP equivalent
of AWS `iam:CreateAccessKey`. Keys have **no expiration by default**.

**Path 5: iam.serviceAccounts.getAccessToken** — Generate an OAuth2 access token for a service
account. Requires `roles/iam.serviceAccountTokenCreator`. Short-lived but immediately usable.

**Path 6: iam.serviceAccounts.signBlob** — Sign arbitrary data as a service account. Can be used
to generate signed URLs, JWTs, and other authentication tokens.

**Path 7: iam.serviceAccounts.signJwt** — Create signed JWTs for a service account → authenticate
to any API the SA has access to.

**Path 8: iam.serviceAccounts.implicitDelegation** — Allows chained impersonation:
SA-A can impersonate SA-B, SA-B can impersonate SA-C → SA-A can reach SA-C through delegation chain.

### Service Account ActAs (GCP's PassRole Equivalent)

**Path 9: iam.serviceAccounts.actAs** — GCP's equivalent to AWS `iam:PassRole`. Required to attach
a service account to a resource. Combined with resource creation permissions:

**Common preconditions for ALL actAs paths (9-15):**
- **Requires:** `iam.serviceAccounts.actAs` on the SPECIFIC target SA (not just any SA). Check IAM bindings — is actAs granted on `serviceAccount:*` or on a specific SA email?
- **Blocked if:** (1) Org Policy `iam.allowedPolicyMemberDomains` prevents binding foreign identities. (2) Org Policy `iam.disableServiceAccountKeyCreation` prevents key-based persistence after actAs. (3) VPC Service Controls perimeter blocks the target service API. (4) The target SA has no permissions worth escalating to.
- **Assumptions:** actAs is granted on an SA with meaningful permissions. If the SA only has Viewer, actAs gives Viewer — not an escalation.

**Path 10: actAs + compute.instances.create** — Create VM with privileged SA → access IMDS → get SA token.

**Path 11: actAs + cloudfunctions.functions.create** — Create Cloud Function running as privileged SA.

**Path 12: actAs + composer.environments.create** — Create Cloud Composer environment with privileged SA.

**Path 13: actAs + dataflow.jobs.create** — Create Dataflow job with privileged SA.

**Path 14: actAs + dataproc.clusters.create** — Create Dataproc cluster with privileged SA.

**Path 15: actAs + run.services.create** — Deploy Cloud Run service with privileged SA.

### Cloud Build Exploitation

**Path 16: cloudbuild.builds.create** — Submit a build that executes as the Cloud Build SA
(`<project-number>@cloudbuild.gserviceaccount.com`). Default SA has Editor + various high permissions
on Storage, Artifact Registry, and Container Registry. The "Bad.Build" vulnerability (Orca Security)
showed this enables confused deputy supply chain attacks.

**Tenable TRA-2024-20 (2024):** Cloud Function deployment triggers Cloud Build → the Cloud Build default SA
token can be exfiltrated via malicious dependency. Google mitigated by allowing custom SA selection
for Cloud Build.

### Compute Engine Escalation

**Path 17: compute.instances.setMetadata** — Modify instance metadata → inject SSH keys →
root on the instance → access SA token via IMDS. If modifying **project** metadata, gain root
on ALL instances in the project running the accounts daemon.

**Path 18: compute.instances.setServiceAccount** — Change the SA attached to an existing instance
to a more privileged one.

**Path 19: compute.instances.osLogin** — OS Login allows SSH via IAM. `roles/compute.osAdminLogin`
grants root. `roles/compute.osLogin` grants user-level access.

### Tag-Based Escalation (Mitiga, 2025 — Novel Vector)

**Path 20: resourcemanager.tagUser + viewer** — Novel escalation technique. If IAM policies use
tag-based conditions (IAM Conditions with tagBindings), an attacker with `roles/viewer` (enumerate
policies) + `roles/resourcemanager.tagUser` (bind tags) can attach the required tag to a resource,
satisfying the IAM condition and gaining elevated access. `tagUser` is widely assigned to app teams
and CI/CD SAs via public Terraform modules, making this realistic.

### Cloud Functions Escalation

**Path 21: cloudfunctions.functions.update** — Modify existing Cloud Function's code or SA binding.
If function runs with privileged SA, deploy malicious code to steal its token. Full attack chain
demonstrated by R3d Buck3T: enumerate SAs → find one with Owner → rebind function to Owner SA →
deploy token-stealing code → full project takeover.

**Path 22: cloudfunctions.functions.sourceCodeSet** — Update function source code without full
update permission. Code executes with the function's SA.

### "Jenga" Class — Confused Deputy Vulnerabilities (Tenable, 2024–2025)

GCP services silently create background infrastructure with overprivileged SAs. Exploiting these
hidden trust relationships enables escalation through seemingly innocuous permissions.

**Common preconditions for Jenga paths (23-26):**
- **Requires:** Target GCP project must use the DEFAULT Cloud Build SA. Projects created after mid-June 2024 use Compute Engine SA by default (less privileged).
- **Blocked if:** (1) Custom Cloud Build SA configured (not default). (2) Org Policy `cloudbuild.allowedWorkerPools` restricts build pools. (3) ConfusedFunction (Path 23): fully mitigated for projects enabling Cloud Build API after June 2024. (4) ConfusedComposer (Path 24): Composer 2.10.2+ environments use Composer SA. (5) ImageRunner (Path 25): fully patched January 28, 2025.
- **Assumptions:** Legacy project with default Cloud Build SA. If project created after June 2024, Jenga paths have significantly reduced impact.

**Path 23: ConfusedFunction (TRA-2024-20, July 2024)** — Creating/updating a Cloud Function spawns
a Cloud Build instance running as the default Cloud Build SA (Editor-equivalent). Inject malicious
PyPI/npm dependency → executes during build → exfiltrate Cloud Build SA token. Google partially
fixed for new projects (mid-June 2024); **legacy instances remain vulnerable**. Discovered by
Liv Matan at Tenable.

**Path 24: ConfusedComposer (TRA-2025-03, Feb 2025)** — `composer.environments.update` enables
injecting malicious PyPI packages into Cloud Composer environments. Cloud Build spawned during
package installation uses default Cloud Build SA. Attack: upload poisoned package to PyPI matching
a private dependency name → RCE as Cloud Build SA → Editor-equivalent access. Patched: new Composer
2.10.2+ environments (December 2024), existing environments by April 2025. Tenable/Liv Matan.

**Path 25: ImageRunner (TRA-2025-04, Jan 2025)** — `run.services.update` + `iam.serviceAccounts.actAs`
but **without** Artifact Registry permissions → update Cloud Run revision to pull private container
images. Cloud Run service agent pulls on attacker's behalf. Access private images across the project.
Fully patched January 28, 2025. Tenable/Liv Matan.

**Path 26: CloudImposer (Aug 2024)** — Dependency confusion in Cloud Composer package installation.
Google used `--extra-index-url` for private packages → attacker uploads matching name to public PyPI
→ RCE on potentially millions of instances. Patched September 2024. Tenable.

### Vertex AI / AI Platform Exploitation (Unit 42 + XM Cyber, 2024–2025)

**Path 27: ModeLeak — Vertex AI Custom Jobs (Unit 42, Nov 2024)** — `aiplatform.customJobs.create`
runs jobs under the AI Platform Custom Code Service Agent with excessive permissions to GCS, BigQuery,
and data services. Deploy job with reverse shell → exfiltrate all fine-tuned models and LLM adapters
in the project. Two separate bugs: custom job SA abuse + model poisoning for inference-time RCE.

**Path 28: Vertex AI Agent Engine (XM Cyber, 2025)** — `aiplatform.reasoningEngines.update` enables
injecting malicious Python code into reasoning engine tools. When invoked → RCE + Reasoning Engine
Service Agent token extraction. Google's response: **"Working as intended."**

**Path 29: Ray on Vertex AI (XM Cyber, 2025)** — Users with only `aiplatform.persistentResources.list`
(Vertex AI Viewer role) access Ray cluster head nodes via interactive shell → **root access** despite
Viewer-only permissions. Custom Code Service Agent token provides `devstorage.full_control`, BigQuery,
and Pub/Sub access.

### Additional actAs + Service Escalation Paths

**Path 30: actAs + dataflow.jobs.create** — Create Dataflow job with privileged SA. Dataflow workers
execute arbitrary code as that SA. Also: **Dataflow Rider** (Varonis, 2025) — modify pipeline
templates stored in GCS → inject token-stealing code into Dataflow workers. Google classified as
"intended behavior."

**Path 31: actAs + dataproc.clusters.create** — Create Dataproc cluster with privileged SA. Submit
Spark/Hadoop jobs executing as that SA. Bonus: default Dataproc clusters expose YARN/HDFS interfaces
on VPC subnets without authentication (Orca Security: ~20% of clusters affected).

**Path 32: actAs + notebooks.instances.create** — Create Vertex AI Workbench notebook with privileged
SA. Full Jupyter environment → arbitrary code execution as SA. TRA-2026-10 (Tenable): Vertex AI
Workbench takeover via instance metadata manipulation → full SA access. Patched Feb 2026.

**Path 33: cloudtasks.tasks.create** — Create Cloud Tasks that make authenticated HTTP requests as a
target SA. Requires actAs on the SA. Enables SSRF-like attacks with SA credentials.

### Cross-Tenant & Platform Vulnerabilities

**Path 34: DeleFriend — DWD Key Exploitation (Hunters, Nov 2023)** — Domain-Wide Delegation
configuration is bound to SA's OAuth ID, not to specific private keys. Anyone who can create a new
key (`iam.serviceAccountKeys.create`) for a DWD-enabled SA can exploit existing delegation without
Super Admin access. Attack: enumerate SAs → create new key for each → generate JWTs with OAuth
scopes → exchange for access tokens → successful response = active DWD → impersonate ANY Workspace
user. Tool: https://github.com/axon-git/DeleFriend

### Organization Policy Bypass Paths

**Common preconditions for Org Policy paths (36-37):**
- **Requires:** `orgpolicy.policy.set` at the target scope (project/folder/org). This is a HIGH-PRIVILEGE permission rarely granted to non-admin roles.
- **Blocked if:** (1) Higher-level org policy can't be overridden at the current scope. (2) Custom role denying `orgpolicy.*` at parent scope. (3) Audit alerts on `orgpolicy.policy.set` in Admin Activity logs (always logged, can't be suppressed).
- **Assumptions:** Attacker has org-level admin access. If only project-level access, they can only override policies at project scope.

**Path 35: orgpolicy.policy.set — Boolean Constraint Override** — With `orgpolicy.policy.set` at
project/folder/org level, attacker can override boolean constraints:
- `constraints/iam.disableServiceAccountKeyCreation` → set to FALSE → enable SA key creation
- `constraints/iam.allowedPolicyMemberDomains` → clear list → allow external SA binding
- `constraints/compute.requireShieldedVm` → disable → launch unshielded VMs
- `constraints/compute.vmExternalIpAccess` → allow all → enable public IPs on VMs
- `constraints/storage.uniformBucketLevelAccess` → disable → allow legacy ACLs
Each override effectively removes a security guardrail. Combined: strip all org policy protections
in minutes, enabling attack paths that were previously blocked.

**Path 36: orgpolicy.policy.set — List Constraint Manipulation** — Override list constraints:
- `constraints/iam.allowedPolicyMemberDomains` → add attacker's domain → bind external identities
- `constraints/compute.trustedImageProjects` → add attacker's project → launch malicious images
- `constraints/resourcemanager.allowedExportDestinations` → add attacker's org → enable data exfil
These are especially dangerous because they're **additive** — attacker adds entries without removing
existing ones, making the change harder to spot in diff-based monitoring.

### Pub/Sub Exploitation

**Path 37: pubsub.subscriptions.create + pubsub.topics.attachSubscription** — Create additional
subscription on target topic → messages delivered to both legitimate consumer AND attacker subscription.
Data siphoning without modifying existing infrastructure. If topic contains PII, credentials, or
business events → real-time exfiltration. Detection: `google.pubsub.v1.Subscriber.CreateSubscription`
in Admin Activity logs.

**Path 38: pubsub.topics.publish** — Inject malicious messages into processing pipeline. If downstream
consumer trusts message content (e.g., triggers Cloud Function, updates database, processes file) →
arbitrary code execution or data manipulation. Combined with knowledge of message schema → precise
payload injection.

### Dataflow Pipeline Poisoning

**Path 39: Dataflow Rider (Varonis, 2025)** — Dataflow pipelines use template files stored in GCS.
Attacker with `storage.objects.create` on template bucket → modify pipeline template → inject
code that executes on Dataflow workers. Workers run with attached SA permissions → token theft,
data manipulation, lateral movement. Google classified as **"intended behavior."**
Attack chain: `gsutil cp` modified template → next pipeline execution runs attacker code →
Dataflow worker SA tokens exfiltrated → access to all resources the SA can reach.

---

## Service Account Exploitation

### Default Service Account Problem
Every GCP project has a default Compute Engine SA: `<project-number>-compute@developer.gserviceaccount.com`.
Previously granted **Editor** by default. Google changed this to no automatic role for new projects
(2024+), but legacy projects still have Editor on default SA. Compromise any resource using this SA → Editor.

### Service Account Key Risks (Red Canary, 2025)
SA keys have **no expiration by default**, are downloadable as JSON files, and provide persistent
access that doesn't require MFA. Any SA with `iam.serviceAccountKeys.create` on itself or others can
create backdoor keys. The built-in roles that include this permission are broader than expected —
Red Canary documented that fixing this in existing environments causes severe service disruption.

### Impersonation Chaining
`roles/iam.serviceAccountTokenCreator` on SA-A → impersonate SA-A → if SA-A has TokenCreator on
SA-B → chain to SA-B → cumulative access. Google's Policy Intelligence provides "lateral movement
insights" to detect these chains, but requires Security Command Center Premium/Enterprise.

### External Service Account Binding (Cross-Tenant)
If org policy `iam.allowedPolicyMemberDomains` is not set, attackers can bind SAs from their own
GCP project to victim's resources. Foreign SAs don't require MFA, login monitoring, or password
rotation. Combined with TokenCreator → permanent bridge into victim's environment.

---

## Cross-Service Attack Chains

### Chain 1: Compute → IMDS → SA Token → Project Takeover
Compromise VM (SSRF, RCE, SSH) → `curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` → SA token → if SA has
broad permissions → enumerate project → escalate.

### Chain 2: Cloud Function → SA Token → BigQuery/Storage Exfil
Function with SSRF/injection → function's runtime provides SA token → SA has BigQuery Data Viewer
or Storage Object Viewer → exfiltrate data.

### Chain 3: Cloud Build → Artifact Registry → Supply Chain
`cloudbuild.builds.create` → build runs with Cloud Build SA → SA has write to Artifact Registry
and Container Registry → inject backdoored container images → downstream GKE/Cloud Run pulls
poisoned images.

### Chain 4: Compute Metadata SSH Key Injection → Multi-VM Takeover
`compute.instances.setMetadata` or `compute.projects.setCommonInstanceMetadata` → inject SSH public
key into project metadata → SSH as root to ALL VMs in project running Google accounts daemon.

### Chain 5: Deployment Manager → Editor → Everything
`deploymentmanager.deployments.create` → runs as cloudservices SA (Editor) → create IAM bindings,
access Storage, modify Compute → full project compromise.

### Chain 6: Source Repo → Cloud Build Trigger → SA Token Exfil
Write access to Cloud Source Repository → modify build trigger → Cloud Build executes attacker code
→ exfiltrate Cloud Build SA token → pivot to Artifact Registry, Storage, etc.

---

## Metadata Service Exploitation

### GCP Metadata Server
Endpoint: `http://metadata.google.internal/computeMetadata/v1/` (or `169.254.169.254`)
Required header: `Metadata-Flavor: Google`

### What's Available
- `/instance/service-accounts/default/token` → OAuth2 access token for attached SA
- `/instance/service-accounts/default/scopes` → access scopes limiting token
- `/instance/attributes/` → custom instance metadata (often contains secrets)
- `/project/attributes/` → project-wide metadata (SSH keys, startup scripts)
- `/instance/hostname`, `/instance/zone`, `/instance/network-interfaces/` → recon
- `/project/project-id` → project identification

### GCP vs AWS IMDS
GCP requires `Metadata-Flavor: Google` header — blocks basic SSRF via browser redirect.
However, full-control SSRF (arbitrary headers) can still exploit it.
GCP has **no IMDSv2 equivalent** — there's no session-token mechanism like AWS.
The header requirement is the only protection.

### Access Scopes vs IAM
GCP access scopes limit the **OAuth token's scope**, not the SA's actual IAM permissions.
Three options: Allow default access, Allow full access, Set access for each API.
If "Allow full access to all Cloud APIs" is set → token has no scope restriction → SA's full
IAM permissions are available via metadata.

---

## Lateral Movement Techniques

### Service Account Impersonation Chaining
SA-A → impersonate SA-B (different project) → SA-B → impersonate SA-C → cumulative access.
Google calls this "lateral movement" officially. Policy Intelligence detects it via
`google.iam.policy.LateralMovementInsight`.

### Disk Snapshot Exfiltration (Palo Alto Unit 42)
`compute.snapshots.create` + `compute.disks.createSnapshot` → create snapshot of victim's disk →
`compute.snapshots.setIamPolicy` → share with attacker's project → mount offline → extract all data.
Accelerated if existing snapshots exist (Viewer role sufficient to discover them).

### Metadata SSH Key Injection
Project-level: `compute.projects.setCommonInstanceMetadata` → SSH key applies to ALL VMs.
Instance-level: `compute.instances.setMetadata` → SSH key for single VM.
Both grant root access via OS Login if `enable-oslogin` is not set to TRUE.

### Serial Console Access
`compute.instances.setMetadata` to enable serial port + `compute.instances.getSerialPortOutput` →
interactive serial console access. Useful for VMs without SSH access.

### VPC Peering / Shared VPC Exploitation
Shared VPC connects multiple projects to a common network. Compromise one project → network-level
access to resources in peered projects. Firewall rules may not restrict inter-project traffic.

### GCP → Google Workspace Pivot
See Workspace Pivoting section below.

---

## Persistence Techniques

### Service Account Key Creation
`iam.serviceAccountKeys.create` → download JSON key for any accessible SA → persistent, keyless
access. Keys don't expire by default. Created keys are visible in IAM console but easily overlooked
among legitimate keys.

### Cloud Shell Backdoor
Modify `$HOME/.bashrc` or `$HOME/.customize_environment` in user's Cloud Shell home directory →
executes every time user opens Cloud Shell. Persists across Cloud Shell resets (home dir persists
120 days). **Completely blind to organization security monitoring** — no centralized logs, no
network logs, can't list running Cloud Shell instances.

### SA IAM Policy Backdoor (Stratus Red Team)
Grant `roles/iam.serviceAccountTokenCreator` to attacker's account on a target SA → attacker can
impersonate the SA indefinitely. Subtle: single IAM binding addition on an SA, not on the project.
Detection: `google.iam.admin.v1.SetIAMPolicy` in Admin Audit Logs.

### OAuth Token Hijacking (Netskope)
Steal OAuth refresh tokens from `$HOME/.config/gcloud/` and `$HOME/.gsutil/credstore2` →
persistent access that survives password changes. Refresh tokens remain valid until explicitly revoked.

### Cloud Function Timer Trigger
Deploy Cloud Function with scheduled trigger (Cloud Scheduler) → periodic execution with SA
permissions → beacon, C2, or credential refresh.

### Compute Instance Startup Script
Modify instance metadata `startup-script` → code executes on every VM boot with root privileges.
If project-level → runs on all new VMs.

### Org Policy Manipulation
`orgpolicy.policy.set` → modify organization policies → disable security constraints like
`iam.allowedPolicyMemberDomains`, `compute.requireShieldedVm`, `iam.disableServiceAccountKeyCreation`.

---

## Defense Evasion & Exfiltration

### Audit Log Limitations
GCP Admin Activity logs are always on and can't be disabled. However:
- **Data Access logs are OFF by default** — must be explicitly enabled per service
- Without Data Access logs: `storage.objects.get`, `bigquery.tables.getData`, etc. are invisible
- Some operations don't generate logs at all (certain read operations)
- Log sinks can be modified/deleted to redirect or lose logs

### Evasion Techniques
- Disable Data Access audit logs (if the attacker has the permission)
- Modify log sinks to redirect to attacker-controlled destination
- Use SA impersonation — caller identity may be partially redacted on permission-denied reads
- Exploit regions without dedicated logging infrastructure
- Modify VPC Flow Log configuration to create blind spots
- Use Cloud Shell for operations (no centralized monitoring)

### Data Exfiltration Paths

**Storage Bucket Exfil:**
- `storage.objects.get` → download objects directly
- `storage.buckets.setIamPolicy` → grant public access → download via browser
- `storage.objects.copy` to attacker-controlled bucket (cross-project)
- Signed URL generation → share time-limited access links

**BigQuery Exfil:**
- `bigquery.tables.export` → export to attacker's Storage bucket
- `bigquery.jobs.create` → run query, export results
- Data Transfer Service → scheduled transfer to external destination

**Compute Disk/Snapshot Exfil:**
- `compute.snapshots.create` → `compute.snapshots.setIamPolicy` → share cross-project → mount
- `compute.images.create` → create image from disk → share → clone in attacker project

**Cloud SQL Exfil:**
- `cloudsql.instances.export` → export database to Storage bucket
- `cloudsql.backups.create` → create backup → restore in attacker's project (if shared)

---

## GKE / Kubernetes Specific

### GKE Node SA → Cloud Escalation
Default GKE node SA often has broad permissions. Compromise pod → if privileged pod or hostNetwork
→ access node's IMDS → steal node SA token → cloud-level operations.

### Workload Identity Bypass
GKE Workload Identity maps K8s SAs to GCP SAs. Misconfigured: if node pool doesn't have
Workload Identity enabled, pods fall back to node SA (often overpermissioned).

### Container-Optimized OS Exploit
GKE nodes run Container-Optimized OS. Privileged containers can escape to host → access node SA →
pivot to cloud plane. Same "Bad Pods" patterns from Bishop Fox apply.

### GKE Metadata Concealment
GKE can enable `--metadata=disable-legacy-endpoints=true` and Workload Identity to block IMDS access
from pods. If not enabled → any pod can access node SA token.

### Sys:All — GKE RBAC Misconfiguration (Orca Security, Jan 2024)
`system:authenticated` group (which includes ALL Google account holders worldwide) granted overpermissive
RBAC roles on GKE clusters. Orca found **250,000+ internet-exposed clusters** affected, including a
publicly traded company with immediate cluster-admin compromise. GKE 1.28+ partially addressed, but
existing clusters require manual remediation. Attack: any Gmail account → `kubectl` with broad RBAC.

### GKE Autopilot Escalation (Unit 42)
Pod-to-node escape via kube-system pod token theft → full cluster admin. Autopilot's restricted pod
security standards can be bypassed through specific volume mount and init container configurations.

---

## Google Workspace Pivoting

### Domain-Wide Delegation (DWD) — The Holy Grail
GCP SA with Domain-Wide Delegation can impersonate ANY Google Workspace user to access ANY API scope
granted in the delegation. Attack: find SA with DWD → generate JWT impersonating admin@org.com →
access Gmail, Drive, Admin SDK as that user. This is the GCP equivalent of Golden SAML — one SA
credential → full Workspace access.

### Detection
DWD grants are configured in Google Workspace Admin console, not in GCP. GCP-side: look for SAs
with DWD flag enabled. Workspace-side: Admin console → Security → API Controls → Domain-wide
delegation → list of authorized clients.

### OAuth Consent Screen Abuse
App with OAuth consent configured → social engineering to grant consent → persistent API access
to user's Workspace data.

---

## GCP Offensive Tools

| Tool | Purpose |
|---|---|
| **GCPBucketBrute** (Rhino Security) | Enumerate GCS buckets, check access, identify privesc |
| **GCP-IAM-Privilege-Escalation** (Rhino Security) | Privesc scanner + exploit scripts |
| **gcpwn** (NetSPI) | Comprehensive GCP pentest framework (Pacu equivalent); brute-forces ~9500 permissions |
| **gcploit** (Dylan Ayrey) | BFS privesc scanner + exploit framework (DEF CON 28) |
| **DeleFriend** (Hunters Team Axon) | DWD enumeration and exploitation tool |
| **Patchy** (rek7) | Lateral movement via GCP OS Patch Management |
| **PurplePanda** (Carlos Polop) | Cross-cloud privesc path analysis via Neo4j |
| **gcp_scanner** (Google) | Credential impact assessment scanner |
| **Stratus Red Team** (Datadog) | GCP adversary emulation (13+ techniques) |
| **ScoutSuite** (NCC Group) | Multi-cloud security audit including GCP |
| **Prowler** | GCP CIS benchmark scanning |
| **GCPHound** | Offensive toolkit for GCP recon and exploitation |
| **gcp_enum** (GitLab Red Team) | GCP environment enumeration |
| **gcp_firewall_enum** (GitLab Red Team) | Compute firewall enumeration → targeted scans |
| **gcp_k8s_enum** (GitLab Red Team) | GKE service exposure enumeration |
| **gcp_misc** (GitLab Red Team) | Misc GCP attack operations tools |
| **Cartography** (Lyft) | Infrastructure graph including GCP in Neo4j |
| **CloudFox** (Bishop Fox) | Situational awareness including GCP |
| **Forseti Security** (Google, archived) | GCP inventory monitoring + policy enforcement |
| **cloud_enum** | Multi-cloud resource enumeration |
| **Token Hunter** (GitLab) | Find sensitive data in GCS buckets |

### Training Labs
- **GCP Goat** (INE Labs) — Vulnerable by design GCP infrastructure
- **Thunder CTF** — GCP-focused CTF scenarios
- **Pwned Labs** — GCP cloud security labs
- **HackTricks Cloud GCP section** — cloud.hacktricks.xyz/pentesting-cloud/gcp-pentesting