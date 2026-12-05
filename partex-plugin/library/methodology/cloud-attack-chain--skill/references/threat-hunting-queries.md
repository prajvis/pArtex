# Threat Hunting Queries — CloudTrail, Azure Activity Log, GCP Audit Log

When analyzing log data, use these provider-specific hunting patterns to identify indicators of
compromise, privilege escalation, persistence, and evasion.

---

## AWS CloudTrail Hunting Queries

### Privilege Escalation Indicators
- `CreatePolicyVersion` / `AttachUserPolicy` / `AttachRolePolicy` / `PutUserPolicy` → IAM policy changes
- `CreateAccessKey` for users other than the caller → credential minting for other principals
- `UpdateAssumeRolePolicy` → trust policy modification (backdoor cross-account access)
- `CreateRole` + `AttachRolePolicy` in quick succession → new admin role creation
- `PassRole` events followed by `CreateFunction` / `RunInstances` → service-based escalation
- `UpdateFunctionCode` → Lambda code replacement (potential backdoor injection)
- `CreateLoginProfile` / `UpdateLoginProfile` for other users → console access creation
- `iam:AddUserToGroup` where group has admin policies → group-based escalation

### Persistence Indicators
- `CreateAccessKey` → new long-lived credentials (especially for service accounts)
- `CreateTrustAnchor` (IAM Roles Anywhere) → external CA-based persistent access
- `PutRule` / `PutTargets` (EventBridge) → automated trigger creation
- `CreateSchedule` (EventBridge Scheduler) → cron-based persistence
- `CreatePipe` (EventBridge Pipes) → data stream hijacking
- `RegisterDelegatedAdministrator` → org-level privilege expansion
- `CreateAccountAssignment` (SSO) → SSO backdoor assignment
- `CreatePermissionSet` (SSO) → new privileged permission set

### Evasion Indicators
- `StopLogging` / `DeleteTrail` / `UpdateTrail` → CloudTrail manipulation
- `PutEventSelectors` with `readWriteType: WriteOnly` → blind to read operations
- `DeleteFlowLogs` → VPC flow log removal
- `DisableAlarmActions` → alert suppression
- `DeleteDetector` (GuardDuty) → threat detection removal
- `UpdateDetector` with features disabled → selective detection gap
- `PutBucketLogging` with logging disabled → S3 access log removal
- `ModifySnapshotAttribute` to external account → silent data exfil via snapshot

### Lateral Movement Indicators
- `AssumeRole` chains: A → B → C in short timeframe → role chaining
- `SendCommand` (SSM) → remote command execution across instances
- `SendSSHPublicKey` (EC2 Instance Connect) → SSH key injection
- `GetCredentialsForIdentity` (Cognito) → identity pool credential exchange
- `AssumeRoleWithWebIdentity` from unexpected OIDC providers → federation abuse
- `AssumeRoleWithSAML` from unknown assertion → SAML abuse

### Exfiltration Indicators
- Bulk `GetObject` (S3) from single IP in short timeframe → data download
- `Decrypt` (KMS) spikes → encrypted data access
- `GetSecretValue` (Secrets Manager) bulk access → credential harvesting
- `ModifySnapshotAttribute` making snapshot public → disk exfil
- `CreateDBSnapshot` + `ModifyDBSnapshotAttribute` → RDS data exfil
- `CopySnapshot` to external account → cross-account exfil

### Organizations / SSO Indicators
- `CreatePolicy` (type SCP/RCP) or `AttachPolicy` → guardrail modification
- `DetachPolicy` → SCP removal from OU
- `LeaveOrganization` → attempt to strip all SCPs
- `InviteAccountToOrganization` → external account addition
- `CreateAccountAssignment` / `CreatePermissionSet` → SSO manipulation

---

## Azure Activity Log Hunting Queries

### Privilege Escalation Indicators
- `Microsoft.Authorization/roleAssignments/write` → RBAC assignment creation
- `Microsoft.Authorization/roleDefinitions/write` → custom role creation/modification
- `Microsoft.Authorization/elevateAccess/action` → Elevated Access Toggle (Global Admin → all subs)
- `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action` → MI assignment to resources
- `Microsoft.KeyVault/vaults/secrets/getSecret/action` → secret access (with high volume = harvesting)
- App Registration modifications: new credentials added, permissions granted, redirect URIs changed

### PIM-Specific Indicators
- `Microsoft.Authorization/roleAssignmentScheduleRequests/write` → PIM activation request
- `Microsoft.Authorization/roleManagementPolicies/write` → PIM policy modification (approval/MFA removal)
- Eligible role activation outside business hours → suspicious timing
- Multiple role activations for same principal in short timeframe → privilege accumulation
- `Microsoft.Authorization/roleEligibilityScheduleRequests/write` → new eligible assignment creation

### Conditional Access Indicators
- `Microsoft.Aad/ConditionalAccess/Policies/write` → CA policy modification
- `Microsoft.Aad/ConditionalAccess/NamedLocations/write` → trusted location manipulation
- Sign-ins from unexpected locations immediately after named location changes → CA bypass
- `Microsoft.Aad/AuthenticationStrength/Policies/write` → MFA strength modification
- Sign-ins using legacy authentication protocols → potential CA bypass
- Device code flow authentication for service accounts → unusual pattern

### Persistence Indicators
- `Microsoft.ManagedIdentity/Identities/write` → new Managed Identity creation
- `Microsoft.Aad/Applications/credentials/write` → new app credential (secret/cert)
- `Microsoft.Aad/ServicePrincipals/credentials/write` → SP credential addition
- `Microsoft.Aad/Applications/owners/write` → app ownership change
- `Microsoft.Automation/automationAccounts/runbooks/write` → runbook creation/modification
- `Microsoft.Logic/workflows/write` → Logic App creation (potential MI abuse)
- Federation changes: new federated domain, SAML certificate modification
- `Microsoft.Management/managementGroups/write` → MG creation or modification
- `Microsoft.Management/managementGroups/subscriptions/write` → subscription moved between MGs
- `Microsoft.Authorization/policyAssignments/write` at MG scope → org-wide policy changes
- `Microsoft.Authorization/roleAssignments/write` at MG scope → tenant-wide RBAC

### Lateral Movement Indicators
- `Microsoft.Compute/virtualMachines/runCommand/action` → VM command execution
- `Microsoft.DevTestLab/schedules/write` → Intune-like code push
- Cross-tenant sign-ins (B2B) from unexpected tenants
- `Microsoft.Synapse/workspaces/integrationRuntimes/write` → data integration abuse

### Exfiltration Indicators
- `Microsoft.Storage/storageAccounts/listKeys/action` → storage key access
- Bulk blob downloads from single IP → data exfil
- `Microsoft.Sql/servers/databases/export/action` → database export
- `Microsoft.KeyVault/vaults/secrets/backup/action` → Key Vault backup (contains all secrets)
- OAuth consent grants for external applications → data access via Graph API

---

## GCP Audit Log Hunting Queries

### Privilege Escalation Indicators
- `google.iam.admin.v1.SetIAMPolicy` → IAM binding changes (any resource)
- `google.iam.admin.v1.CreateServiceAccountKey` → SA key creation (persistence + escalation)
- `google.iam.admin.v1.CreateServiceAccount` → new SA creation
- `google.cloud.resourcemanager.v3.Projects.SetIamPolicy` → project-level IAM changes
- `google.cloud.resourcemanager.v3.TagBindings.CreateTagBinding` → tag-based escalation (Mitiga)
- `cloudfunctions.functions.update` / `.create` → function code replacement
- `deploymentmanager.deployments.insert` → Deployment Manager escalation
- `compute.projects.setCommonInstanceMetadata` with SSH key changes → project-wide SSH injection

### Jenga/Confused Deputy Indicators
- Cloud Build triggered by Cloud Functions deployment → check if Build SA is default (Editor)
- Composer environment update followed by Cloud Build activity → ConfusedComposer pattern
- Cloud Run revision update pulling images from unexpected AR repositories → ImageRunner pattern
- Unexpected PyPI/npm package installations during function/Composer deploys → supply chain

### Persistence Indicators
- `google.iam.admin.v1.CreateServiceAccountKey` → SA key creation
- `storage.hmacKeys.create` → HMAC key creation (unauditable for user accounts)
- `compute.instances.setMetadata` with `startup-script` changes → boot-time backdoor
- `cloudfunctions.functions.create` + `cloudscheduler.jobs.create` → serverless cron backdoor
- `orgpolicy.policy.set` → org policy weakening
- `resourcemanager.projects.setIamPolicy` adding external members → external access grant
- External SA binding from unknown project → cross-tenant persistence

### Evasion Indicators
- `logging.sinks.delete` / `logging.sinks.update` → log sink manipulation
- `logging.logMetrics.delete` → alert metric removal
- `logging.exclusions.create` → log exclusion filter (silent log dropping)
- Data Access log configuration changes → audit visibility reduction
- Operations from Cloud Shell → completely invisible to org monitoring
- SA impersonation where `GenerateAccessToken` caller differs from expected → token abuse

### Lateral Movement Indicators
- `google.iam.credentials.v1.GenerateAccessToken` → SA impersonation (chain detection: multiple
  in sequence across different SAs/projects)
- `compute.projects.setCommonInstanceMetadata` → SSH key injection to all VMs
- `osconfig.patchDeployments.create` → OS Patch Management abuse (Patchy)
- `sts.googleapis.com/ExchangeToken` → Workload Identity Federation token exchange (cross-cloud)
- Snapshot creation + sharing to external project → offline data access
- Cloud Functions/Run invocations from unexpected sources → code injection exploiting deployed services

### Exfiltration Indicators
- Bulk `storage.objects.get` from single IP (requires Data Access logs enabled)
- `bigquery.jobs.create` with destination in external project → cross-project query exfil
- `compute.snapshots.create` + `compute.snapshots.setIamPolicy` adding external → disk exfil
- `cloudsql.instances.export` → database export to GCS
- `pubsub.subscriptions.create` on existing topics → message siphoning
- DWD `GenerateAccessToken` + Gmail/Drive API calls → Workspace data exfil
- `getSerialPortOutput` for data extraction → control plane C2 bypass

### Detection Blind Spots to Remember
- Data Access logs are OFF by default (except BigQuery) → storage/secrets reads invisible
- Cloud Shell activity → zero org visibility
- HMAC key creation by user accounts → not logged
- GCS `objects.get` = download/copy/preview indistinguishable (even with detailed logging)
- IAM audit logs delayed 1h-1day → real-time detection unreliable
- Startup script content not logged → only metadata change event visible
