# AWS Attack Paths Reference — 58 Validated Privilege Escalation Vectors

## Table of Contents
1. [Direct IAM Policy Manipulation (Paths 1-7)](#direct-iam-policy-manipulation)
2. [Credential Theft & Account Takeover (Paths 8-10)](#credential-theft)
3. [PassRole + Service Exploitation (Paths 11-22)](#passrole-exploitation)
4. [Permission Boundary Attacks (Paths 23-28)](#boundary-attacks)
5. [Lambda-Specific Escalation (Paths 29-31)](#lambda-escalation)
6. [Trust Policy Manipulation (Paths 32-35)](#trust-policy)
7. [New 2024-2026 Vectors (Paths 36-48)](#new-vectors)
8. [Dangerous Permission Combinations](#dangerous-combos)
9. [Cross-Service Attack Chains](#cross-service-chains)
10. [S3 Misconfiguration Taxonomy](#s3-taxonomy)
11. [IMDS Exploitation](#imds-exploitation)

---

## Direct IAM Policy Manipulation

**Path 1: iam:CreatePolicyVersion** — Create new version with `Action:*,Resource:*`, set as default. Full admin.

**Path 2: iam:SetDefaultPolicyVersion** — Revert to a previous more-permissive policy version.

**Path 3: iam:AttachUserPolicy / AttachGroupPolicy / AttachRolePolicy** — Attach `AdministratorAccess` to self/group/role.

**Path 4: iam:PutUserPolicy / PutGroupPolicy / PutRolePolicy** — Create inline policy with arbitrary permissions.

**Path 5: iam:AddUserToGroup** — Add self to an admin group.

**Path 6: iam:CreatePolicy + iam:AttachUserPolicy** — Create a new admin policy and attach it.

**Path 7: iam:TagRole/TagUser + ABAC bypass** — If policies use tag-based conditions, modify tags to match allowed conditions.

---

## Credential Theft & Account Takeover

**Path 8: iam:CreateAccessKey** (on other users) — Generate access keys for a more-privileged user.

**Path 9: iam:CreateLoginProfile** — Create console password for a user lacking one.

**Path 10: iam:UpdateLoginProfile** — Reset existing user's console password.

---

## PassRole + Service Exploitation

PassRole is the **single most exploited permission** in AWS. Combined with service creation:

**Common preconditions for ALL PassRole paths (11-22):**
- **Requires:** `iam:PassRole` on the specific target role (not just any role). Check the `Resource` field — `*` means any role, specific ARN means only that role.
- **Blocked if:** (1) Permission boundary on the calling principal excludes PassRole or the target service action. (2) SCP denies `iam:PassRole` or the service action. (3) PassRole condition key `iam:PassedToService` restricts which services. (4) Target role's trust policy doesn't trust the service being used.
- **Assumptions:** No permission boundary. No SCP restricting PassRole. Target role trusts the relevant service.

**Path 11: PassRole + lambda:CreateFunction + lambda:InvokeFunction** — Create Lambda with admin role, invoke for arbitrary API execution.

**Path 12: PassRole + ec2:RunInstances** — Launch EC2 with admin instance profile, access role creds via IMDS.

**Path 13: PassRole + cloudformation:CreateStack** — Deploy stack with admin service role → stack creates arbitrary resources.

**Path 14: PassRole + glue:CreateDevEndpoint** — Create Glue dev endpoint with admin role, SSH in for credentials.

**Path 15: PassRole + ecs:RegisterTaskDefinition + ecs:RunTask** — Run ECS task with admin task role.

**Path 16: PassRole + sagemaker:CreateNotebookInstance** — Notebook with admin role, open Jupyter for credential access.

**Path 17: PassRole + datapipeline:CreatePipeline + PutPipelineDefinition + ActivatePipeline** — Pipeline with elevated role.

**Path 18: PassRole + codebuild:CreateProject** — Build project with admin service role.

**Path 19: PassRole + codestar:CreateProject** — CodeStar project inheriting privileged role.

**Path 20: PassRole + glue:CreateJob / glue:UpdateJob** — Glue ETL jobs with elevated roles.

**Path 21: PassRole + autoscaling:CreateLaunchConfiguration + CreateAutoScalingGroup** — ASG instances with admin profiles.

**Path 22: PassRole + ec2:RequestSpotInstances** — Spot instances with elevated instance profiles.

---

## Permission Boundary Attacks

These REMOVE restrictions rather than adding permissions — equally dangerous:

**Path 23: iam:DeleteRolePermissionsBoundary** — Remove boundary that constrains a role.

**Path 24: iam:DeleteUserPermissionsBoundary** — Remove boundary constraining a user.

**Path 25: iam:PutRolePermissionsBoundary** — Replace restrictive boundary with permissive one.

**Path 26: iam:PutUserPermissionsBoundary** — Same for users.

**Path 27: iam:DeleteRolePolicy / DeleteUserPolicy** — Delete explicit deny policies.

**Path 28: iam:DetachRolePolicy / DetachUserPolicy** — Detach managed deny policies.

---

## Lambda-Specific Escalation

**Path 29: lambda:UpdateFunctionCode** — Replace code of Lambda with privileged role → execute as that role.

**Path 30: lambda:UpdateFunctionConfiguration** — Add malicious Layer to existing function.

**Path 31: lambda:AddPermission** — Modify resource-based policy for cross-account invocation.

---

## Trust Policy Manipulation

**Common preconditions for trust policy paths (32-35):**
- **Requires:** `iam:UpdateAssumeRolePolicy` on the specific target role.
- **Blocked if:** (1) SCP denies `iam:UpdateAssumeRolePolicy`. (2) Permission boundary excludes it. (3) Role is a service-linked role (trust policy immutable).
- **Assumptions:** Target role is customer-managed, not service-linked.

**Path 32: iam:UpdateAssumeRolePolicy** — Modify privileged role's trust to allow self to assume it.

**Path 33: sts:AssumeRole chaining** — Role A → Role B → Role C, cumulative permissions.

**Path 34: Cross-account wildcard trust** — `"Principal": {"AWS": "*"}` without conditions.

**Path 35: Confused Deputy** — Trust policy trusts service without `sts:ExternalId` or source conditions.

---

## New 2024-2026 Vectors

**Path 36: Bedrock AgentCore (2025)** — `iam:PassRole` + `bedrock-agentcore:CreateCodeInterpreter` + `InvokeCodeInterpreter`. Create AI code interpreter with privileged role for arbitrary code execution. First AI-era privesc vector.

**Path 37: Misconfigured OIDC Federation (2024-2025)** — GitHub Actions/GitLab CI trust policies lacking `sub` claim validation. Any GitHub repo assumes target role when only `aud` is checked. Tool: `oidc-scanner-aws` (Tinder Security Labs).

**Path 38: CVE-2024-28056 (Amplify)** — Same-account exploitation of Amplify's Cognito configuration for overpermissioned role assumption.

**Path 39: SageMaker Presigned Notebook URLs** — `sagemaker:CreatePresignedNotebookInstanceUrl` grants Jupyter access with full SageMaker execution role permissions.

**Path 40: ECScape - ECS Cross-Task Credential Theft (Black Hat 2025)** — Compromised container queries IMDS for EC2 role creds, discovers ACS endpoint via `ecs:DiscoverPollEndpoint`, impersonates ECS agent via WebSocket to steal credentials for ANY other task on same host. CloudTrail attributes stolen calls to victim task role.

**Path 41: EKS Pod Identity Credential Interception (Wiz, 2025)** — Pod Identity Agent exchanges JWT for IAM creds over unencrypted HTTP. Containers with `hostNetwork: true` sniff credentials of other pods.

**Path 42: CodeBuild Supply Chain — "CodeBreach" (Wiz, 2025-2026)** — Unanchored regex in ACTOR_ID webhook filter allowed unauthenticated PR trigger → leaked GitHub admin tokens → full takeover of aws-sdk-js-v3 (powers AWS Console). Disclosed Aug 25, 2025 → AWS patched within 48h → additional hardening Sep 2025 → public disclosure Jan 15, 2026. Dubbed "bigger than SolarWinds" potential.

### HackingThe.Cloud Additional Vectors (2024-2025)

**Path 43: GitLab OIDC Misconfiguration (AWS Console Default-Vulnerable)** — When creating IAM roles via AWS Console with GitLab as Web Identity provider, the console generates a trust policy WITHOUT `sub` condition. Unlike GitHub Actions and Terraform Cloud (where AWS added mandatory fields), GitLab OIDC roles are **vulnerable by default** via the AWS Console. Any GitLab project can assume the role. RCPs can mitigate. Documented by Nick Frichette, HackingThe.Cloud.

**Path 44: Terraform Cloud OIDC Misconfiguration** — Same pattern as GitLab. Trust policy with only `aud` check → any Terraform Cloud workspace can assume the role. Attacker creates a Terraform workspace in their own org, generates JWT, calls `sts:AssumeRoleWithWebIdentity`. Can then deploy resources (including backdoor IAM roles) in victim account.

**Path 45: whoAMI — AMI Name Confusion Attack (fwd:cloudsec 2025)** — Attacker publishes AMI with a name matching internal naming convention → victim's automation (Terraform, launch templates) pulls attacker's AMI instead of legitimate one → EC2 launches with attacker-controlled OS → full code execution with instance role.

**Path 46: Public Resource Exploitation Playbook (HackingThe.Cloud)** — Multiple AWS resources can be misconfigured to be publicly accessible and exploited programmatically:
- **Public RDS Snapshots**: `rds:DescribeDBSnapshots --include-public` → restore to attacker account → full database access
- **Public AMIs**: Search by account ID → launch in attacker account → extract secrets from filesystem
- **Public EBS Snapshots**: `ec2:DescribeSnapshots --restorable-by-user-ids all` → copy + mount → extract data
- **Public ECR Repositories**: Pull container images → analyze for secrets, backdoor
- **Public Lambda Layers**: Discover + analyze shared layers for credential exposure

**Path 47: Cognito User Pool Self-Signup Abuse** — If Cognito User Pool doesn't enforce Admin-only signup, attacker can sign up using just the Client ID (extractable from frontend source code). New account → authenticated identity pool access → potentially exchange for AWS IAM credentials via Cognito Identity Pool. Combined with CVE-2024-28056 (Amplify) for role assumption.

**Path 48: IAM Roles Anywhere Persistence (Stratus Red Team, Sept 2025)** — Attacker generates own CA certificate → registers as Trust Anchor in victim account (`rolesanywhere:CreateTrustAnchor`) → creates Profile linking to target IAM roles → signs client certificates with attacker CA → generates on-demand temporary AWS credentials from OUTSIDE AWS. Persists through key rotation, doesn't require existing credentials after setup. Detectable via `CreateTrustAnchor` in CloudTrail.

### AWS Organizations Attack Paths

**Common preconditions for Organizations paths (49-52):**
- **Requires:** Management account access OR delegated administrator for the specific service. Member accounts CANNOT perform these actions.
- **Blocked if:** (1) Attacker is in a member account (Org APIs only work from management account). (2) `organizations:*` actions restricted by SCP on the management account.
- **Assumptions:** Attacker has compromised a principal in the management account. If the input shows member account context, these paths are NOT applicable.

**Path 49: organizations:CreateAccount** — Create a new AWS account within the org. Attacker becomes
root of the new account. New account inherits org's SCPs but attacker has full admin within. Use as
staging/pivot point or to generate credentials outside monitoring scope. The management account's
CloudTrail may not monitor new member account activity by default.

**Path 50: SCP Manipulation — organizations:CreatePolicy + organizations:AttachPolicy** — Modify or
replace Service Control Policies to remove security guardrails org-wide. Detach deny-list SCPs from
OUs → member accounts regain restricted permissions. Attach permissive SCPs → override security
baselines. Combined with `organizations:UpdatePolicy` to silently weaken existing SCPs.

**Path 51: Delegated Administrator Abuse — organizations:RegisterDelegatedAdministrator** — Register
attacker-controlled member account as delegated admin for services (SecurityHub, GuardDuty, Config,
CloudFormation StackSets). Delegated admin can push configurations org-wide, disable security
findings, or deploy resources across all member accounts via StackSets.

**Path 52: organizations:InviteAccountToOrganization** — Invite external attacker-controlled account
into org. Account gains access to shared resources (RAM shares, VPC peering, org-level roles).
Combined with `organizations:MoveAccount` to place invited account in permissive OU with weak SCPs.

### AWS SSO / IAM Identity Center Attack Paths

**Common preconditions for SSO paths (53-55):**
- **Requires:** IAM Identity Center instance must exist in the account/org. SSO permissions (`sso:*`, `sso-directory:*`) on the calling principal.
- **Blocked if:** (1) SCP denies SSO actions. (2) Identity Center uses external IdP (not built-in directory) — Path 55 (directory user creation) doesn't apply. (3) Permission set maximum session duration limits blast window.
- **Assumptions:** Identity Center is deployed and the calling principal has SSO permissions.

**Path 53: sso:CreatePermissionSet + sso:AttachManagedPolicyToPermissionSet** — Create a new SSO
permission set with AdministratorAccess (or custom inline policy), then assign it to any account.
This is the modern equivalent of `iam:CreateUser` + `iam:AttachUserPolicy` for SSO-based orgs.
Most enterprise AWS environments use SSO as primary access method — compromising the Identity Center
instance = compromising all member accounts.

**Path 54: sso:CreateAccountAssignment** — Assign any user/group to any AWS account with any
permission set. Attack: create backdoor SSO user → assign AdministratorAccess to target accounts →
access any account via SSO portal. Bypasses per-account IAM controls entirely.

**Path 55: sso-directory:CreateUser + sso:CreateAccountAssignment** — If using Identity Center's
built-in directory (not external IdP), create a new user and assign it to accounts. The user
appears as a legitimate SSO identity. Combined with `identitystore:CreateGroupMembership` to add
existing backdoor user to privileged groups.

### Expanded Bedrock / GenAI Attack Surface

**Common preconditions for Bedrock paths (56-58):**
- **Requires:** Bedrock must be enabled in the account/region. Model access is opt-in per model.
- **Blocked if:** (1) Bedrock not enabled. (2) SCP restricts `bedrock:*` actions. (3) VPC endpoint policy limits Bedrock access. (4) Guardrails configured (Path 58 specifically targets guardrail bypass).
- **Assumptions:** Bedrock is enabled with at least one model accessible.

**Path 56: Bedrock Knowledge Base Data Poisoning** — `bedrock:UpdateDataSource` or `s3:PutObject`
on Knowledge Base source bucket → inject adversarial documents → RAG pipeline returns attacker-
controlled content to all users querying the knowledge base. No model retraining needed — data
source update triggers automatic re-indexing. Enables: misinformation injection, prompt injection
via retrieved documents, credential harvesting via crafted responses.

**Path 57: Bedrock Model Access Control Bypass** — `bedrock:InvokeModel` without
`bedrock:GetFoundationModelAgreement` → invoke models the account has access to. Combined with
`bedrock:CreateModelCustomizationJob` → fine-tune foundation models with malicious training data →
model produces attacker-desired outputs. `bedrock:GetModelInvocationLoggingConfiguration` reveals
whether model invocations are being logged.

**Path 58: Bedrock Agent Prompt Injection** — `bedrock:InvokeAgent` with crafted input that
bypasses guardrails → agent executes attacker instructions against connected data sources (S3,
knowledge bases, Lambda functions). If agent has Lambda action groups with broad permissions →
indirect code execution. Guardrail bypass techniques: encoding, multi-turn context manipulation,
instruction hierarchy exploitation.

### Resource Control Policies (RCPs)

RCPs are the resource-based complement to SCPs. Where SCPs restrict principal actions, RCPs restrict
resource-level access (e.g., "no external access to any S3 bucket in this org"). Key analysis points:
- `organizations:CreatePolicy` (type: RESOURCE_CONTROL_POLICY) → create/modify RCPs
- RCPs can prevent cross-account resource sharing, external principal access, and public resource exposure
- If RCPs are NOT deployed → no resource-level guardrails exist
- Management account is EXEMPT from RCPs (same as SCPs) — compromise management account = bypass all policies

---

## Dangerous Permission Combinations

| Combination | Risk | Attack Vector |
|---|---|---|
| `s3:GetObject` + `iam:PassRole` | HIGH | Read secrets from S3, use PassRole to escalate |
| `ec2:DescribeInstances` + `ssm:SendCommand` | HIGH | Enumerate targets, execute commands as root |
| `lambda:UpdateFunctionCode` + `lambda:InvokeFunction` | CRITICAL | Arbitrary code exec with Lambda's role |
| `iam:CreateUser` + `iam:AttachUserPolicy` | CRITICAL | Create admin backdoor user |
| `sts:AssumeRole` + `iam:UpdateAssumeRolePolicy` | CRITICAL | Modify trust, assume any role |
| `s3:PutObject` on CodePipeline source bucket | HIGH | Inject code into deployment pipeline |
| `ecr:PutImage` + ECS auto-deploy | CRITICAL | Supply chain via container image |
| `secretsmanager:GetSecretValue` + broad scope | HIGH | Credential harvesting |
| `kms:Decrypt` + `s3:GetObject` (encrypted buckets) | HIGH | Access encrypted data |
| `logs:CreateExportTask` + `s3:GetObject` | MEDIUM | Exfiltrate CloudWatch logs |
| `iam:CreateServiceLinkedRole` + service abuse | MEDIUM | Create roles that bypass normal IAM controls |
| `organizations:LeaveOrganization` | CRITICAL | Strip SCPs, remove centralized controls |
| `ec2:ModifySnapshotAttribute` + external account | HIGH | Exfil entire disk volumes |
| `lambda:AddLayerVersionPermission` | HIGH | Share malicious layer cross-account |
| `s3:PutBucketPolicy` on CloudTrail bucket | CRITICAL | Modify access → log tampering/deletion |

---

## Cross-Service Attack Chains

### Chain 1: S3 → Lambda → IAM
Accessible S3 bucket → contains Lambda deployment package → attacker uploads modified code → Lambda deploys → executes attacker code with function role.

### Chain 2: EC2 IMDS → IAM → Secrets Manager → Database
EC2 with SSRF (IMDSv1) → `169.254.169.254` → instance role creds → `secretsmanager:GetSecretValue` → database credentials → full data access. **This is the Capital One breach pattern (106M customers).**

### Chain 3: CloudFormation → IAM → Everything
`cloudformation:*` + `iam:PassRole` → create stack with admin role → stack creates new admin user + access keys → exfiltrate to attacker S3 → persistent admin access.

### Chain 4: SSM Parameter Store → Lambda Env → Database
SSM parameters with DB connection strings → Lambda reads at runtime → env vars visible via `lambda:GetFunction` → attacker reads env → connects to DB directly.

### Chain 5: Heroku/CI-CD → AWS Credentials → Cascade
Third-party config vars contain AWS keys → keys have broad S3/IAM perms → compromise third-party → read config → use AWS creds → Secrets Manager → cascading access.

### Chain 6: GitHub Actions → OIDC → Cross-Account
Misconfigured OIDC trust (no `sub` check) → any GitHub repo assumes role → role has cross-account trust → pivot to production account → data access.

### Chain 7: ECR → ECS/EKS → Node IAM
Push backdoored container image to ECR → ECS/EKS pulls on deploy → container executes with task/pod role + node role via IMDS → cloud plane access.

### Chain 8: CodeBuild → Artifact Poisoning → Everything
`codebuild:StartBuild` or modified buildspec → inject into build output → downstream services consume poisoned artifact → supply chain compromise.

### Chain 9: EventBridge → Lambda → Persistence + Lateral Movement
EventBridge rule targeting specific API calls → trigger Lambda with broad permissions → persistent
monitoring + automated response to attacker-defined events.

---

## EventBridge Exploitation

### Persistence via EventBridge Rules
`events:PutRule` + `events:PutTargets` → create rules that trigger on specific CloudTrail events.
Attacker creates rule: "when `DeleteAccessKey` is called for my backdoor key, immediately create
a new key via Lambda." Self-healing persistence — every time defender removes the key, a new one
appears automatically. Also useful for: re-creating deleted IAM users, re-attaching removed policies,
re-enabling disabled trails.

### Cross-Account Event Buses
`events:PutPermission` → allow external AWS account to send events to your bus. Reverse:
`events:CreateEventBus` with resource policy allowing attacker account → siphon events to external
account. Cross-account event buses can be used for:
- **Data exfiltration:** Forward CloudTrail events (containing API call details) to attacker account
- **Lateral movement:** Attacker sends crafted events → trigger Lambda in victim account
- **Persistence:** Event bus permission survives IAM cleanup if not specifically audited

### EventBridge Scheduler
`scheduler:CreateSchedule` → create cron-based or rate-based triggers executing Lambda/StepFunctions/
ECS tasks with a specified IAM role. Attack: create schedule with 1-minute interval → Lambda mints
new credentials → exfiltrates to attacker. Schedules are often overlooked during incident response
because they're separate from EventBridge Rules in the console. `scheduler:GetSchedule` for recon.

### EventBridge Pipes
`pipes:CreatePipe` → connect event sources (SQS, DynamoDB Streams, Kinesis, Kafka) directly to
targets (Lambda, StepFunctions, API destinations). Attack: create pipe on DynamoDB Stream → every
database change forwarded to attacker-controlled HTTPS endpoint. Real-time data exfiltration that
bypasses application-level monitoring.

### Detection
EventBridge rule creation appears as `PutRule` in CloudTrail. Scheduler as `CreateSchedule`.
Pipes as `CreatePipe`. But: defenders must specifically monitor these API calls — they're not in
default GuardDuty findings. Most SOC playbooks don't include EventBridge in their IAM cleanup
procedures, making it an effective persistence mechanism.

---

## S3 Misconfiguration Taxonomy

### Access Levels (most to least dangerous)
1. **Public Anonymous** — `"Principal": "*"` with no conditions → anyone on internet
2. **Authenticated AWS Users** — `"Principal": {"AWS": "*"}` → any AWS account globally
3. **Cross-Account Explicit** — Specific account ID → intended but verify authorization
4. **Same-Account Broad** — `"Principal": {"AWS": "arn:aws:iam::SELF:root"}` → any identity in account
5. **Specific Principal** — Scoped to specific role/user → evaluate that principal's trust

### Critical S3 Actions to Flag
- `s3:PutBucketPolicy` → attacker rewrites policy for full access
- `s3:PutBucketAcl` → same via ACL
- `s3:PutObject` on code/deployment buckets → code injection
- `s3:PutReplicationConfiguration` → silent data exfil to attacker bucket
- `s3:PutLifecycleConfiguration` → schedule data deletion (ransomware)
- `s3:DeleteObject` / `s3:DeleteBucket` → data destruction

### ACL vs Policy — Critical Confusion
ACLs and Policies are evaluated **independently**. Restrictive policy can be overridden by permissive ACL. `AuthenticatedUsers` in ACL = globally authenticated, not your account. `AllUsers` = anonymous. **Always check BOTH.**

---

## IMDS Exploitation

### IMDSv1 vs IMDSv2
- **v1**: Simple GET to `http://169.254.169.254/latest/meta-data/` → SSRF exploitable. Enabled the Capital One breach.
- **v2**: Requires PUT to get session token with TTL, then GET with token header → blocks most SSRF. Default for new instances since November 2023.
- **Check**: `HttpTokens=optional` → v1 still available (critical). `HttpTokens=required` → v2 only (secure).

### What's at the Metadata Endpoint
- `/latest/meta-data/iam/security-credentials/<ROLE>` → full temporary AWS credentials
- `/latest/user-data` → often contains bootstrap secrets, keys, passwords
- `/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance/` → EC2 instance identity

### IMDSv2 Bypass
Full-control SSRF (arbitrary HTTP methods + headers) can still defeat IMDSv2. DNS rebinding attacks in some configurations. Container escapes from EKS/ECS may reach IMDS.

### Detection
- F5 Labs detected a 4-day campaign (March 2025) targeting IMDS via SSRF params (url, dest, file, redirect)
- Wiz documented IMDS anomaly hunting techniques for zero-day discovery
- Any internet-facing EC2 without IMDSv2 enforcement → **CRITICAL finding**
