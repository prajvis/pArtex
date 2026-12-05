# Toxic Combination Engine — Permission Combo Matrix

Individual misconfigurations are often low/medium risk. The real danger emerges when they combine.
After identifying all individual findings, run every finding pair and triple through this matrix.

---

## AWS Toxic Combos

| Combo | Individual Risk | Combined Risk | Result |
|---|---|---|---|
| `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` | Medium each | **CRITICAL** | Create Lambda with target role → execute as that role (severity = role's permissions; blocked if permission boundary or SCP restricts PassRole target) |
| Public S3 + Terraform state / .env files in bucket | Medium + Low | **CRITICAL** | Anon reads → plaintext creds in state → account takeover |
| `sts:AssumeRole` wildcard trust + no ExternalId | Medium + Low | **HIGH** | Any AWS account can assume the role |
| IMDS v1 + broad IAM role + internet-facing EC2 | Medium each | **CRITICAL** | SSRF → cred theft → blast radius of role perms (Capital One pattern) |
| `s3:PutObject` on web bucket + no CloudTrail Data Events | Medium + Medium | **HIGH** | Silent website defacement / cryptominer injection |
| `iam:CreateAccessKey` + `iam:ListUsers` | Medium + Low | **CRITICAL** | Enumerate all users → mint keys for any of them |
| `ecr:PutImage` + ECS auto-deploy | Medium + Low | **CRITICAL** | Supply chain via container image poisoning |
| `events:PutRule` + `lambda:InvokeFunction` | Medium + Medium | **HIGH** | Self-healing persistence: key deleted → EventBridge recreates via Lambda |
| `sso:CreatePermissionSet` + `sso:CreateAccountAssignment` | Medium + Medium | **CRITICAL** | SSO backdoor → admin access to any account |
| `organizations:CreatePolicy` + `organizations:AttachPolicy` | Medium + Medium | **CRITICAL** | SCP manipulation → strip security guardrails org-wide |

## Azure Toxic Combos

| Combo | Individual Risk | Combined Risk | Result |
|---|---|---|---|
| Application.ReadWrite.All + app with Directory role | Medium + Medium | **CRITICAL** | Add creds to privileged SP → Global Admin |
| Managed Identity + cross-service attachment | Medium + Low | **HIGH** | Compromise one service → pivot via shared MI |
| Contributor + Automation Account with RunAs | Medium + Medium | **CRITICAL** | Deploy runbook → execute as RunAs SP → escalate |
| PIM eligible assignment + no approval gate | Medium + Low | **CRITICAL** | Self-activate → instant privileged access without oversight |
| Conditional Access gap + stolen PRT | Medium + Medium | **CRITICAL** | Replay PRT from non-compliant device → bypass device compliance CA |
| App Registration + federated credential without subject | Medium + Low | **HIGH** | Any identity from OIDC provider can authenticate as the app |
| Service Connection (Owner) + ADO pipeline access | Medium + Medium | **CRITICAL** | Pipeline compromise → full Azure subscription takeover |

## GCP Toxic Combos

| Combo | Individual Risk | Combined Risk | Result |
|---|---|---|---|
| `iam.serviceAccountKeys.create` + DWD-enabled SA | Medium + Medium | **CRITICAL** | Mint key → impersonate any Workspace user (DeleFriend) |
| `compute.admin` + SA with broad permissions on VMs | Medium + Medium | **CRITICAL** | SSH key injection → all VMs → steal all SA tokens |
| `storage.admin` (allUsers) + `logging.admin` (allAuthenticatedUsers) | High + High | **EXTINCTION** | Blind monitoring → exfil everything undetected |
| `actAs` + `cloudfunctions.functions.create` | Medium + Medium | **HIGH** | Deploy function as privileged SA → token theft |
| Editor role on CI/CD SA + SA key in pipeline config | Medium + Medium | **CRITICAL** | Pipeline compromise → project-wide access |
| `cloudfunctions.functions.create` + default Cloud Build SA (Jenga) | Low + Medium | **CRITICAL** | ConfusedFunction: dependency injection → Editor-equivalent |
| `composer.environments.update` + default Cloud Build SA | Low + Medium | **CRITICAL** | ConfusedComposer: PyPI injection → Editor-equivalent |
| `aiplatform.customJobs.create` + default AI Platform SA | Low + Medium | **HIGH** | ModeLeak: job runs as overprivileged service agent |
| `roles/viewer` + `roles/resourcemanager.tagUser` + conditional IAM bindings | Low + Low + Medium | **CRITICAL** | Tag-based escalation: satisfy conditions → gain elevated access |
| `orgpolicy.policy.set` + `iam.serviceAccountKeys.create` | Medium + Medium | **CRITICAL** | Disable key creation constraint → mint keys for any SA |
| `pubsub.subscriptions.create` + sensitive topic | Low + Medium | **HIGH** | Silent data siphoning from message streams |

## Cross-Cloud Toxic Combos

| Combo | Individual Risk | Combined Risk | Result |
|---|---|---|---|
| AWS OIDC trust (no sub) + GCP WIF (no condition) + Azure federated cred (no subject) | Medium each | **EXTINCTION** | Single GitHub/GitLab compromise → all three clouds |
| CI/CD SA with multi-cloud credentials | Medium | **CRITICAL** | Pipeline compromise = multi-cloud credential harvest |
| Terraform state in public S3/GCS + multi-provider config | Medium + Low | **CRITICAL** | One state file → credentials for AWS + Azure + GCP |

---

## How to Use

After listing all individual findings, systematically check: does Finding A + Finding B
create a higher-risk combination than either alone? If yes, this combo becomes an Attack Path.
A finding that appears in multiple combos is a **force multiplier** — prioritize its remediation.

**Process:**
1. List all individual findings from the config
2. For each finding, scan the relevant provider table above
3. Check if any other finding in your list matches the combo partner
4. If match found → the combo becomes an Attack Path with the Combined Risk rating
5. Findings appearing in 3+ combos = highest remediation priority
