# Lateral Movement Reference — AWS and Azure

## Table of Contents
1. [AWS Lateral Movement](#aws-lateral-movement)
2. [Azure Lateral Movement](#azure-lateral-movement)
3. [Cross-Environment Movement](#cross-environment)

---

## AWS Lateral Movement

### SSM SendCommand — Most Powerful Single Permission
`ssm:SendCommand` enables remote code execution on ANY SSM-managed EC2 instance via `AWS-RunShellScript` or `AWS-RunPowerShellScript`. Works on private instances with no internet if VPC endpoints exist. Executes as root/SYSTEM. Produces CloudTrail `SendCommand` events.

**Detection:** CloudTrail `SendCommand` API call. Alert on unusual source principals or target instances.

### EC2 Instance Connect SSH Key Injection
Documented by Unit 42 in real-world attacks:
1. Compromise initial EC2 → query IMDS for IAM creds
2. Enumerate other instances + security groups
3. `ec2-instance-connect:SendSSHPublicKey` → push temp SSH key to target
4. SSH in within 60 seconds (key expires)
5. Steal creds from target's IMDS

Often combined with `AuthorizeSecurityGroupIngress` to open SSH on previously firewalled instances.

### Cross-Account Role Assumption
AWS Organizations creates cross-account roles in child accounts with **guessable names and admin permissions** by default (`OrganizationAccountAccessRole`). Even ReadOnlyAccess in management account → full network recon (VPN shared secrets, on-prem IPs, account hierarchy).

**Role chaining:** Account A → Role B → Role C can reach otherwise inaccessible accounts through transitive trust.

### IMDS Credential Pivoting
Classic vertical movement: compromise EC2 → curl IMDS → steal temp creds (valid 6-12 hours) → pivot from network plane to cloud plane. **This enabled the Capital One breach (106M customers, $80M penalty).**

### Lambda Function Chaining
Compromise one Lambda → use execution context to invoke other functions, access databases, interact with S3/DynamoDB. If Lambda has VPC access → network-level lateral movement within VPC.

### EKS/K8s Pod-to-Cloud
Compromise pod → access IMDS (if IMDSv2 not enforced or pod has hostNetwork) → steal node IAM role creds → escalate within AWS. Alternatively use EKS Pod Identity token exchange.

### Security Group Manipulation
`AuthorizeSecurityGroupIngress` → open ports on previously protected instances. `AuthorizeSecurityGroupEgress` → enable data exfiltration paths.

### ECR Image Poisoning
Push backdoored container images to ECR → ECS/EKS pulls on next deploy → code executes with task/pod role permissions.

### SNS/SQS Interception
Subscribe to SNS topics or poll SQS queues to intercept inter-service messages containing credentials, tokens, or sensitive data.

### EC2 Snapshot Sharing
`ec2:ModifySnapshotAttribute` → share EBS snapshot to attacker account → mount offline → extract all data including credentials, private keys, database files.

---

## Azure Lateral Movement

### Pass-the-PRT (Primary Refresh Token)
The dominant Azure lateral movement technique. PRTs provide SSO across all Azure/M365 apps, valid 90 days.

**Attack chain:**
1. Compromise Hybrid/Azure AD joined machine
2. Extract PRT: Mimikatz, pypykatz, or AADInternals `Get-AADIntUserPRTToken`
3. Import PRT cookie (`x-ms-RefreshTokenCredential`) into Chrome DevTools
4. Navigate to Microsoft login → access as victim

**Bypasses MFA** because PRT carries MFA claims from original authentication.

### Pass-the-Cookie / Token Replay
Steal session cookies via AiTM phishing (Evilginx, Modlishka) → import into browser → bypass MFA entirely. Targets: `ESTSAUTH`, `ESTSAUTHPERSISTENT` cookies for Entra ID sessions.

### Device Code Phishing
Abuse OAuth device code flow to steal tokens. Used by **Storm-2372** and **Midnight Blizzard (APT29)** in real-world campaigns. Attacker generates device code → social-engineers victim to enter code → attacker receives auth token.

### Intune-Based Code Execution (Mandiant, IBM X-Force)
Principals with `DeviceManagementConfiguration.ReadWrite.All` or Intune Administrator → deploy malicious PowerShell scripts or apps via Intune to managed devices, including Privileged Access Workstations. Scripts execute on next device check-in. **Cloud-to-on-prem lateral movement.**

### Cross-Tenant Synchronization Abuse (XINTRA)
Weaponize Entra ID Cross-Tenant Sync for tenant-to-tenant movement:
1. Create cross-tenant access policy (`crossTenantAccessPolicy/partners/create`)
2. Enable cross-tenant sync (`identitySynchronization/basic/update`)
3. Provision attacker account into victim tenant
4. Sign in and switch directories

### Temporary Access Pass Abuse (Dirk-jan Mollema)
Cloud-to-on-prem bridge:
1. Provision TAP for target user
2. Use TAP to request PRT
3. Enrich PRT with MFA claim
4. Use Cloud Kerberos Trust for TGT
5. Recover on-prem NT hash

### Azure AD Connect Exploitation
Compromise sync server → extract sync account credentials (`MSOL_` account with `Directory Synchronization Accounts` role) → full Entra ID read/write including password hash sync.

### Azure DevOps Pipeline Lateral Movement
Modify pipeline YAML → exfiltrate Service Principal tokens → use SP for Azure resource access. Service Connection credentials can provide Subscription Contributor access.

### ConsentFix OAuth Phishing (Mitiga, 2025)
Browser-based attack exploiting OAuth authorization code flow to steal tokens, **bypassing phishing-resistant auth and passkeys**. Represents evolution of consent grant phishing.

---

## Cross-Environment Movement

### Cloud-to-On-Prem Paths
- **Azure:** Intune script deployment, TAP→PRT→TGT chain, AD Connect credential extraction
- **AWS:** SSM SendCommand to domain-joined instances, VPN config extraction via ReadOnly access

### On-Prem-to-Cloud Paths
- **Golden SAML:** AD FS compromise → forge SAML tokens → access any federated cloud app
- **AD Connect:** Sync server compromise → Entra ID write access
- **Stolen cloud credentials:** AWS keys or Azure SP secrets in on-prem config files

### Cross-Cloud Paths
- Shared credentials between AWS and Azure (common in multi-cloud environments)
- CI/CD pipelines with access to both cloud providers
- Federated identity providers trusted by multiple clouds

---

## GCP Lateral Movement

### Service Account Impersonation Chaining
`roles/iam.serviceAccountTokenCreator` → generate access token for target SA → if target SA has
TokenCreator on another SA in different project → chain continues. Google's Policy Intelligence
flags these as "lateral movement insights" but requires Security Command Center Premium.

**Detection:** `google.iam.credentials.v1.GenerateAccessToken` in Admin Activity logs. Look for
unusual caller → target SA combinations. Chain detection requires correlating multiple events.

**Cross-project chaining:** SA-A (Project X) → TokenCreator on SA-B (Project Y) → SA-B has
TokenCreator on SA-C (Project Z) → cumulative permissions across 3 projects from single entry point.
Each hop is a separate API call — 3 log entries in 3 different projects. No single view shows the chain.

### Metadata SSH Key Injection
`compute.projects.setCommonInstanceMetadata` → inject SSH key into project metadata → SSH as root
to ALL VMs running the accounts daemon. Instance-level: `compute.instances.setMetadata` for single VM.

**Scope difference:** Project metadata = every VM. Instance metadata = single VM. Attackers always
prefer project-level for maximum coverage. 60-second propagation delay after key injection.

**Detection:** `compute.projects.setCommonInstanceMetadata` in Admin Activity logs. Alert on any
SSH key additions outside of provisioning pipelines. Cross-reference with authorized key management.

### Disk Snapshot Lateral Movement (Unit 42)
`compute.snapshots.create` → snapshot target disk → share to attacker project → mount offline →
extract data, credentials, keys. Even Viewer role + restore permissions in a separate project suffice.

**Why this works:** Snapshot creation is a common operation — not inherently suspicious. Sharing
to external project bypasses all network controls. Offline analysis = no runtime detection.

### Cloud Functions / Cloud Run Code Injection
`cloudfunctions.functions.update` or `run.services.update` → replace function code with payload
that exfiltrates the function's SA token on every invocation. If the function processes sensitive data,
attacker also gets the data itself. The attached SA's permissions become the attacker's permissions.

**Chain potential:** If Cloud Function SA has storage.admin → pivot to all buckets. If SA has
BigQuery access → exfil datasets. If SA has pub/sub → intercept message streams.

### External Service Account Binding
Without `iam.allowedPolicyMemberDomains` org policy → attacker binds SA from their own GCP project
to victim's resources → permanent bridge. Foreign SAs bypass MFA and login monitoring.

**Why this is powerful:** Attacker-controlled SA in attacker-controlled project. Victim cannot
revoke the SA key because it's in a different project. Only removing the IAM binding stops access.
If victim doesn't know the binding exists, access is indefinite.

### GCP → Google Workspace Pivot (Domain-Wide Delegation)
SA with Domain-Wide Delegation → impersonate any Workspace user → access Gmail, Drive, Admin SDK.
This is the GCP equivalent of Golden SAML — one compromised SA → full Workspace access.

**Full chain:** Compromise SA key (via storage bucket, CI/CD pipeline, or metadata) → check if SA
has DWD enabled (Workspace Admin Console → Security → API Controls) → generate JWT with `sub` field
set to target user → exchange for access token → full API access as that user. No MFA, no login event.

**Scope explosion:** Gmail (`mail.google.com`), Drive (`drive`), Admin SDK (`admin.directory.user`,
`admin.directory.group`), Calendar (`calendar`). One SA → every user's email, files, and calendar.

### Cloud Shell as Movement Vector
Compromise user's Cloud Shell (via .bashrc backdoor) → every time user opens Cloud Shell, attacker
gets authenticated shell with user's full permissions. Cloud Shell persists for 120 days of inactivity.

**No centralized monitoring:** Cloud Shell commands are not logged in Cloud Audit Logs. The Shell
runs in a Google-managed VM. `.bashrc` modification persists across sessions. Even if the user
changes their password, Cloud Shell backdoor remains active — it uses the user's OAuth session.

### Workload Identity Federation Cross-Cloud Pivot
If GCP project trusts an external OIDC/SAML provider (AWS, Azure AD) via Workload Identity Federation
→ compromise the external identity → exchange token for GCP SA access. This enables AWS→GCP or
Azure→GCP lateral movement without any GCP-native credentials.

**Detection:** `sts.googleapis.com` ExchangeToken events in Admin Activity logs. Look for unexpected
source provider or unusual timing patterns.

### OS Patch Management Abuse (Patchy)
`osconfig.patchDeployments.create` enables executing arbitrary pre/post-patch scripts across all VMs
in a project. The Patchy tool (github.com/rek7/patchy) automates this for lateral movement —
deploys patch jobs that run attacker scripts on every targeted VM. Scripts execute as root.

### Serial Console Access
Enable serial port access via instance metadata (`serial-port-enable=true`) → connect via
`gcloud compute connect-to-serial-port`. Bypasses all network firewalls and NSGs — operates through
the GCP control plane. Bidirectional data transfer for C2 without any network-level detection.

### Dataproc Cluster Exploitation (Orca Security)
Default Dataproc clusters expose YARN ResourceManager and HDFS NameNode web interfaces on VPC
subnets without authentication. ~20% of Dataproc clusters affected. Submit arbitrary Spark/Hadoop
jobs → code execution on cluster nodes → steal SA tokens from metadata.

### Cached Credential Theft
`~/.config/gcloud/credentials.db` contains cleartext OAuth tokens. `~/.config/gcloud/application_default_credentials.json`
contains refresh tokens with **no specified expiration**. Exfiltrate these files from compromised VMs
or developer workstations → persistent access without generating new authentication events.

### VPC Peering / Shared VPC Movement
In Shared VPC configurations, host and service projects share network infrastructure. Compromising
a VM in one service project → network-level access to resources in other service projects sharing
the same VPC. No IAM boundary crossed — pure network-level lateral movement.
