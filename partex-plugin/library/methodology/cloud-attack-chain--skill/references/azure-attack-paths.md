# Azure Attack Paths Reference — RBAC, Entra ID, and Managed Identity Abuse

## Table of Contents
1. [RBAC Privilege Escalation](#rbac-escalation)
2. [Service Principal Abuse (SpecterOps)](#sp-abuse)
3. [First-Party Application Exploitation (2024-2025)](#first-party-apps)
4. [Managed Identity Escalation](#managed-identity)
5. [Entra ID App Registration Risks](#app-registrations)
6. [nOAuth Vulnerability](#noauth)
7. [Custom Role Escalation Vectors](#custom-roles)
8. [Cross-Service Attack Chains](#azure-chains)
9. [Storage Account Misconfiguration](#storage-misconfig)
10. [Key Vault Exploitation](#key-vault)

---

## RBAC Privilege Escalation

### Dangerous Built-in Roles

**Cross-cutting blockers for Azure RBAC escalation:**
- **Blocked if:** (1) PIM enforces approval workflow for privileged role activation. (2) Conditional Access blocks the principal's sign-in. (3) Azure Policy at Management Group scope prevents resource creation. (4) Microsoft Sentinel alerts on role assignment changes.
- **Assumptions:** No PIM, no CA restrictions, no Azure Policy deny rules. State these in every Azure RBAC attack path.

**CRITICAL tier:**
- **Owner** (subscription) — Full control + role assignment → game over
- **User Access Administrator** (subscription) — Can assign ANY role including Owner to self
- **Contributor** (subscription) — Full control minus role assignments, but can create resources, run commands, modify everything

**HIGH tier:**
- **Virtual Machine Contributor** — `runCommand/action` → RCE on VMs → credential theft from IMDS
- **Key Vault Administrator** — Full secrets access
- **Storage Blob Data Owner** — Read/write all blob data
- **Managed Identity Operator** — Assign managed identities to controlled resources
- **Logic App Contributor** — Create logic apps executing with managed identity
- **Automation Contributor** — Modify runbooks executing with Run As account

**Scope matters critically:** Subscription > Resource Group > Resource. Assignments at subscription cascade to ALL child resources. Management Group assignments cascade to ALL subscriptions.

### Elevated Access Toggle (AZT402)
Global Administrators can toggle a setting in Azure portal granting **User Access Administrator** over ALL subscriptions in the tenant. This is a single-click escalation from Entra ID to Azure Resource Manager scope.

### Cloud Shell .IMG Hijack (AZT403)
Subscription Contributors can modify `.bashrc` in Cloud Shell storage to execute commands when other users open Cloud Shell. Enables lateral movement via shared storage.

---

## Service Principal Abuse (SpecterOps Research)

The most impactful Azure escalation class, documented by Andy Robbins and the SpecterOps team.

**Core attack:** Users with **Application Administrator**, **Cloud Application Administrator**, or **Hybrid Identity Administrator** roles can add credentials to existing Service Principals that hold privileged Entra ID directory roles. Azure's password reset protections do NOT extend to Service Principals.

**Attack chain:**
1. Identify SP with Privileged Role Administrator (or Global Admin)
2. Add new password credential via `New-AzureADServicePrincipalPasswordCredential`
3. Authenticate as the SP
4. Assign Global Administrator to attacker-controlled account
5. Full tenant takeover

**Preconditions for SP abuse:**
- **Requires:** Application Administrator, Cloud Application Administrator, or Hybrid Identity Administrator role. Target SP must have a privileged directory role already assigned.
- **Blocked if:** (1) Conditional Access restricts SP sign-in (CA can target SPs since 2023). (2) Workload Identity protection detects anomalous SP behavior. (3) No SP in the tenant has privileged directory roles.
- **Assumptions:** At least one SP exists with a privileged directory role. CA does not restrict SP authentication.

**Critical insight:** This works because Entra ID treats SP credential addition as an **application management** operation, not a **directory role** operation. The Application Administrator role is intended for app management but enables directory-level escalation through this gap.

---

## First-Party Application Exploitation (2024-2025)

### UnOAuthorized (Semperis, Black Hat 2024)
Eric Woodruff discovered hidden OAuth 2.0 scope permissions in Microsoft first-party applications:
- **Device Registration Service**
- **Viva Engage (Yammer)**
- **Microsoft Rights Management Service**

Application Administrators could add credentials to these SPs, then leverage hidden permissions to add/remove users from privileged roles including Global Administrator. Microsoft patched by removing the vulnerable scopes.

### I SPy (Datadog Security Labs, 2025)
Identified remaining vulnerable Microsoft first-party SPs exploitable via federated credential addition for escalation to Global Administrator. Reported to MSRC January 2025, resolved August 2025.

**Key takeaway for analysis:** When reviewing Entra ID configurations, check for first-party Microsoft SPs with custom credentials added — this should never happen in legitimate configurations.

---

## Managed Identity Escalation

### System-Assigned vs User-Assigned Risk Profile
- **System-assigned:** Tied to one resource. Compromise resource → get identity's permissions.
- **User-assigned:** Independent lifecycle, assignable to multiple resources. **Higher blast radius** — one identity compromised → all resources sharing it are exposed.

### Four Praetorian Escalation Methods via VMs

**Method 1: Command Execution** — `Microsoft.Compute/virtualMachines/runCommand/write` → execute commands → query IMDS → steal MI token

**Method 2: VM Login** — SSH into VM using extensions → query IMDS directly

**Method 3: Attach-and-Execute** — Attach high-privilege user-assigned MI to existing VM → execute commands

**Method 4: Create-Attach-Execute** — Create new VM with admin MI pre-attached → full control

### Logic App + Managed Identity
Logic App Contributors can modify HTTP action workflows to make requests as the Logic App's MI. If MI has Subscription Contributor → full subscription takeover.

### Automation Account Abuse (NetSPI)
Automation Account runbook operators can execute PowerShell as the account's Run As identity (often Contributor by default). Karl Fosaaen documented that even the **Reader role** can extract credentials from Automation Accounts via undocumented JRDS internal API.

### Azure IMDS Token Theft
Endpoint: `http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/`
Header required: `Metadata: true`
Returns: Bearer token for the managed identity. Works from any code on the resource.

**CVE-2025-53767** (CVSS 10.0): SSRF exploiting Azure IMDS to retrieve MI tokens for cross-tenant lateral movement through Azure OpenAI.

---

## Entra ID App Registration Risks

| Finding | Risk | Impact |
|---|---|---|
| App with client secret + `Application.ReadWrite.All` | CRITICAL | Create/modify any app → persistence |
| App with `RoleManagement.ReadWrite.Directory` | CRITICAL | Assign any directory role |
| App with `AppRoleAssignment.ReadWrite.All` | CRITICAL | Self-assign API permissions |
| App with `GroupMember.ReadWrite.All` | HIGH | Add self to privileged groups |
| App with `Mail.ReadWrite` + `Mail.Send` | HIGH | Full mailbox access + impersonation |
| Multi-tenant app with admin consent | HIGH | Any tenant user can authenticate |
| Expired but unrotated client secrets | MEDIUM | Stale credential mgmt → poor hygiene |
| App with `Directory.ReadWrite.All` | HIGH | Modify directory objects broadly |
| Delegated perms with admin consent for all users | HIGH | Consent granted tenant-wide |

### SP Escalation Chains
1. SP with Owner on subscription → full resource control
2. SP with `Application.ReadWrite.All` → create new SP with any perms → persistence backdoor
3. SP with `AppRoleAssignment.ReadWrite.All` → self-grant API permissions
4. SP with `GroupMember.ReadWrite.All` → join privileged security groups

---

## nOAuth Vulnerability (2023-2025)

Discovered by Omer Cohen (Descope), extended by Eric Woodruff (Semperis).

Exploits improper OIDC implementation in SaaS apps that trust unverified email claims from Entra ID tokens. **~10% of tested Entra-integrated SaaS applications** remain vulnerable as of 2025. Enables full account takeover via email claim manipulation.

**Detection in analysis:** Check if applications validate token `sub` (unique identifier) vs relying on mutable `email` or `preferred_username` claims.

---

## Custom Role Escalation Vectors

| Dangerous Action | Risk | Attack |
|---|---|---|
| `Microsoft.Authorization/roleAssignments/write` | CRITICAL | Self-assign Owner role |
| `Microsoft.Authorization/roleDefinitions/write` | CRITICAL | Modify own role to add perms |
| `Microsoft.Compute/virtualMachines/runCommand/action` | HIGH | RCE on VMs |
| `Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action` | HIGH | AKS admin creds |
| `Microsoft.KeyVault/vaults/secrets/getSecret/action` | HIGH | Read secrets |
| `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action` | HIGH | Assign MI to controlled resource |
| `Microsoft.Resources/deployments/write` | HIGH | Deploy ARM templates (arbitrary resources) |
| `Microsoft.Web/sites/publishxml/action` | HIGH | Function App publish credentials |
| `Microsoft.Sql/servers/administrators/write` | HIGH | Make self SQL admin |
| `Microsoft.Storage/storageAccounts/listKeys/action` | HIGH | Shared key = full storage access |

---

## Cross-Service Attack Chains

### Chain 1: App Service → MI → Storage → SQL
App Service with code vuln → MI has Storage Reader + SQL Contributor → read connection strings from blob → connect to SQL → exfiltrate data.

### Chain 2: DevOps → Service Connection → Subscription
Azure DevOps service connection uses SP with Contributor → pipeline YAML in repo with broad write access → modify pipeline → uses service connection → full subscription access.

### Chain 3: Key Vault → App Config → Multi-Service
Key Vault references in App Configuration → App Config readable by multiple services → compromise any one → read App Config → read KV references → escalate.

### Chain 4: NSG Misconfig → VM → MI → Key Vault
NSG allows RDP/SSH from `*` → VM with weak creds → shell → MI token from IMDS → MI has KV secret read → production creds exposed.

### Chain 5: Storage Shared Key → Everything
Storage account with shared key enabled (default) → any principal with `listKeys` gets shared key → full R/W to ALL containers, queues, tables → bypasses all RBAC blob permissions.

---

## Storage Account Misconfiguration

### Access Levels
1. **Anonymous blob access** — `PublicAccess: Blob/Container` → anyone on internet
2. **Shared Key enabled** — `listKeys` = full access, bypasses RBAC
3. **Broad SAS tokens** — Long-lived, wide-permission → treat as credential leak
4. **Broad RBAC** — `Storage Blob Data Owner` at subscription scope
5. **Properly scoped RBAC** — Specific roles on specific containers

### Dangerous Configs
- `allowBlobPublicAccess: true` → containers can be made public
- `allowSharedKeyAccess: true` → shared key bypasses RBAC
- No private endpoint + `Allow All Networks` → public internet access
- `minimumTlsVersion < TLS1_2` → downgrade attacks
- No soft delete / no versioning → permanent data destruction
- SAS token in source code → credential leak

---

## Key Vault Exploitation

### RBAC vs Access Policy Model
**RBAC** (recommended): Granular roles for keys/secrets/certificates, auditable via activity log.
**Access Policy** (legacy): Flat permission list on vault, harder to audit, easier to over-provision.

### Dangerous Permissions
- `secrets/get + secrets/list` on all secrets → read all credentials
- `keys/unwrapKey + keys/decrypt` → decrypt any vault-protected data
- `certificates/get` with exportable private key → steal TLS certs
- `purge` → permanently destroy secrets even with soft-delete
- `backup` → exfiltrate vault contents via backup blob

### Network Exposure
`networkAcls.defaultAction` should be `Deny` with explicit allows. Private endpoint is the secure approach. Public Key Vault = wider attack surface.

---

## Privileged Identity Management (PIM) Bypass

PIM is Azure's JIT (Just-in-Time) privileged access system. Most enterprise environments use it.
Attackers must understand PIM to exploit Azure AD roles effectively.

### Eligible vs Active Assignments
**Active**: Role is always on. **Eligible**: User must "activate" the role (optionally with approval,
MFA, justification). Attack surfaces differ for each:
- Active assignments with no expiry → persistent privileged access, check `scheduledActions`
- Eligible assignments → attacker needs to trigger activation workflow

### PIM Policy Manipulation
`roleManagementPolicies` API → modify PIM activation rules:
- Remove MFA requirement for activation
- Remove approval requirement
- Extend maximum activation duration (up to permanent)
- Disable justification requirement
- Add attacker as approver for privileged roles
Requires: `RoleManagement.ReadWrite.All` or Privileged Role Administrator

### PIM Exploitation Techniques

**Preconditions for PIM bypass:**
- **Requires:** Eligible role assignment on the attacker's principal (for self-activation), OR Privileged Role Administrator / RoleManagement.ReadWrite.All (for policy manipulation).
- **Blocked if:** (1) PIM policy requires approval from a group the attacker doesn't control. (2) PIM policy requires phishing-resistant MFA (FIDO2/WHfB) for activation. (3) PIM alerts are active and monitored.
- **Assumptions:** Attacker has an eligible assignment. PIM policy is misconfigured (no approval, weak MFA, or attacker controls approver).
1. **Self-activation**: If attacker has eligible assignment with no approval → activate immediately
2. **Approval chain abuse**: If attacker controls an approver account → approve own activation
3. **PIM alert suppression**: Disable PIM alerts for anomalous activations
4. **Timing attack**: Activate during maintenance windows when SOC review is minimal
5. **Group-based PIM**: `groups/assignableToRole` → add attacker to PIM-eligible group → inherit role eligibility

### What to Check
- Eligible assignments without approval gates → free escalation
- PIM policies with MFA disabled → activation without 2FA
- Active assignments with no expiry → PIM theater (always-on admin)
- Custom PIM rules that override Global Administrator activation requirements

---

## Conditional Access Bypass (Expanded)

### Device Compliance Bypass
CA policies requiring `compliant device` or `hybrid joined` can be bypassed by:
- Registering rogue device via `deviceRegistrationPolicy` if self-registration enabled
- Using device code flow (grants tokens without device compliance check on some configurations)
- Stealing PRT (Primary Refresh Token) from compliant device → replay from non-compliant device
- Exploiting legacy authentication protocols that don't enforce device state

### Named Location Manipulation
`conditionalAccess/namedLocations` API → modify trusted IP ranges:
- Add attacker's IP range to trusted locations → bypass location-based CA policies
- Requires: `Policy.ReadWrite.ConditionalAccess`
- Detection: Audit log shows `Update conditional access policy` but change details may be buried

### Token Lifetime & CAE Exploitation
- **Long-lived tokens**: Default access token lifetime is 1 hour, but configurable. If token lifetime
  policies set longer durations → stolen tokens usable for extended periods
- **Continuous Access Evaluation (CAE) gaps**: CAE revokes tokens in near-real-time for critical events
  (password change, user disable, location change). But: not all apps support CAE, B2B tokens may not
  be covered, and CAE has a 1-minute grace period minimum
- **Refresh token persistence**: Refresh tokens last up to 90 days. If CA policy changes after token
  issuance, existing tokens may remain valid until natural expiry

### Authentication Strength Bypass
CA policies using `authenticationStrength` (requiring specific MFA methods) can be bypassed if:
- User has weaker MFA method registered alongside strong one
- Fallback authentication methods are enabled
- TAP (Temporary Access Pass) is enabled → bypasses MFA entirely for configured duration

---

## Azure Workload Identity Federation

Azure's implementation of workload identity for external workloads (similar to GCP WIF).

### How It Works
External identity providers (GitHub Actions, GitLab, Terraform Cloud, GCP, other OIDC/SAML)
federate into Azure AD to obtain tokens for Azure resources — no client secrets needed.

### Attack Vectors
- **Missing subject/issuer conditions**: App registration with federated credential lacking specific
  `subject` claim → any identity from that issuer can obtain Azure tokens
- **Overly broad issuer trust**: Trusting entire GitHub org instead of specific repo+branch
- **Cross-tenant abuse**: Federated credential on multi-tenant app → external tenant's identities
  access resources
- **Credential rotation bypass**: Federated credentials don't rotate — the trust relationship is
  permanent until explicitly removed

### What to Check
- `federatedIdentityCredentials` on App Registrations → any without specific subject constraints?
- Apps with both federated credentials AND client secrets → redundant attack surface
- Federated credentials from public OIDC providers (GitHub, GitLab) without repo/branch pinning
