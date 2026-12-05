# Identity Federation Abuse — SAML, OIDC, and Federation Backdoors

## Table of Contents
1. [Golden SAML](#golden-saml)
2. [Silver SAML (2024)](#silver-saml)
3. [Azure AD Federation Backdoor](#federation-backdoor)
4. [OIDC Trust Exploitation](#oidc-exploitation)
5. [Entra ID Actor Token Vulnerability (2025)](#actor-token)
6. [Real-World Case Study: Midnight Blizzard](#midnight-blizzard)

---

## Golden SAML

Originally discovered by CyberArk (Shaked Reiner, 2017). Used in the SolarWinds/SUNBURST attack (2020) — the most significant cloud breach in history.

### Attack Requirements
1. Access to AD FS server (or the token-signing certificate and DKM key)
2. Token-signing certificate (typically in AD FS configuration database)
3. DKM (Distributed Key Manager) master key for decrypting the certificate
4. IdP name, target SPN, user attributes to forge

### Attack Chain
1. Compromise AD FS server (or extract certificate from backup/DKM)
2. Extract token-signing certificate + private key
3. Forge SAML assertion with arbitrary user identity (e.g., Global Admin UPN)
4. Present forged token to relying party (Azure AD, AWS, any SAML SP)
5. Gain access as the impersonated user

### Key Properties
- **Bypasses MFA completely** — MFA is evaluated by the IdP, forged token claims MFA was performed
- **Works against ALL federated services simultaneously** — one certificate, every relying party
- **Extremely difficult to detect** — forged tokens are cryptographically valid
- **Survives password resets** — doesn't depend on user credentials

### Tooling
- **shimit** (CyberArk) — Original Golden SAML tool
- **ADFSDump** — Extract AD FS config and certs
- **ADFSpoof** — Forge SAML tokens from extracted materials
- **WhiskeySAML** — Automated Golden SAML execution
- **ShockNAwe** (Secureworks) — Advanced SAML token forging

### Detection Signals
- SAML tokens with abnormal claims or timing
- Token signing certificate access outside of AD FS
- Login events without corresponding AD FS authentication events
- Token `NotBefore` timestamp inconsistencies

---

## Silver SAML (2024)

The cloud-side evolution of Golden SAML, presented by Semperis (Eric Woodruff) at Black Hat USA 2024 Arsenal.

### Key Difference from Golden SAML
Silver SAML forges authentication responses from **Entra ID directly**, without requiring on-prem AD FS compromise. It targets cloud-native federation where Entra ID acts as the SAML IdP.

### Attack Requirements
1. Access to Entra ID token-signing certificate (extractable by Global Admin or through app registration certificate manipulation)
2. Target application's SAML configuration (entityID, ACS URL)

### Tool
**Silver SAML Forger** — Released at Black Hat 2024 Arsenal. Generates valid SAML responses for any configured relying party.

---

## Azure AD Federation Backdoor

### AADInternals Federation Backdoor
`ConvertTo-AADIntBackdoor` adds a malicious federated domain to an Entra ID tenant, pointing to an attacker-controlled Identity Provider.

**Result:** Any-user impersonation — the attacker's IdP returns SAML tokens for any UPN in the tenant. This provides persistent, undetectable access that survives password resets, MFA changes, and Conditional Access policy updates.

### Detection
- Unexpected federated domains in tenant configuration
- Federation configurations pointing to unknown IdP endpoints
- `Set-MsolDomainFederationSettings` events in audit logs
- Regular audit of `Get-MsolDomain` output for unauthorized domains

---

## GCP Workload Identity Federation (WIF) — External Workload Access

GCP's Workload Identity Federation allows external identities (AWS IAM, Azure AD, GitHub Actions,
GitLab CI, OIDC/SAML providers) to impersonate GCP Service Accounts without long-lived keys.
This is GCP's answer to AWS OIDC federation and Azure Workload Identity.

### How WIF Works
1. Create a Workload Identity Pool (logical grouping of external identities)
2. Add a Provider to the pool (AWS, Azure AD, OIDC, SAML)
3. Map external identity attributes to GCP attributes via attribute conditions
4. Grant the external identity `roles/iam.workloadIdentityUser` on a GCP Service Account
5. External workload exchanges its native token for a GCP access token

### Attack Vectors

**Missing Attribute Conditions (= GCP's "no sub claim" equivalent):**
If the pool provider has no `attribute.condition`, ANY identity from that provider can federate in.
Example: an AWS provider without conditions allows any IAM role in any AWS account to get GCP tokens.

**Overly Broad Conditions:**
`attribute.aws_account == "123456789012"` limits to one AWS account but allows any role in it.
Should also check `attribute.aws_role` for specific role restriction.

**Cross-Cloud Lateral Movement:**
Attacker compromises AWS IAM role → role has WIF access to GCP SA → SA has broad GCP permissions
→ attacker pivots from AWS to GCP without any GCP credentials.

**GitHub Actions / GitLab CI WIF:**
Same OIDC misconfiguration pattern as AWS: if provider conditions don't check `assertion.sub`
for specific repo/branch, any GitHub/GitLab project can obtain GCP SA tokens.

### What to Check in WIF Configurations
1. `attributeCondition` present and specific? (not empty, not broad wildcards)
2. External provider scope narrowed? (specific AWS account + role, specific GitHub org + repo)
3. Target SA permissions minimal? (the SA being impersonated)
4. SA key also exists? (WIF + downloadable key = redundant risk)
5. Audit: `sts.googleapis.com` logs show `ExchangeToken` events for WIF usage

---

## Azure Workload Identity Federation — Secretless Authentication

Azure's implementation of workload identity for external workloads. Allows GitHub Actions, GitLab,
Terraform Cloud, GCP, AWS, and other OIDC/SAML providers to obtain Azure tokens without client secrets.

### How It Works
1. Create a federated identity credential on an App Registration or User-Assigned Managed Identity
2. Configure the external issuer (e.g., `https://token.actions.githubusercontent.com` for GitHub)
3. Set subject and audience constraints
4. External workload presents its native token → Azure AD validates → issues Azure access token

### Attack Vectors

**Missing Subject Constraints:**
Federated credential without specific `subject` claim → any identity from that issuer can authenticate.
Example: GitHub OIDC without `repo:org/repo:ref:refs/heads/main` → any GitHub repo can get Azure tokens.

**Multi-Tenant App Federation:**
Federated credential on a multi-tenant app → identities from ANY Azure AD tenant can authenticate.
Combined with broad API permissions → cross-tenant resource access.

**Credential Stacking:**
App Registration with BOTH federated credentials AND client secrets → redundant attack surface.
Federated credentials don't expire or rotate automatically. If not cleaned up → permanent trust.

**Cross-Cloud Pivoting:**
GCP SA → federated credential on Azure app → Azure resources. AWS role → federated credential →
Azure resources. This creates cross-cloud lateral movement paths that are difficult to monitor
because each hop uses a different cloud's authentication system.

### What to Check
- `GET /applications/{id}/federatedIdentityCredentials` → list all federated credentials
- Subject constraints present and specific? (not wildcards)
- Any federated credentials from public OIDC providers without repo/branch pinning?
- Multi-tenant apps with federated credentials → cross-tenant risk
- Orphaned federated credentials for deleted external resources

---

## OIDC Trust Exploitation

### AWS OIDC Federation Misconfiguration

The most prevalent CI/CD-to-cloud attack vector as of 2025.

**Vulnerable pattern — audience-only check:**
```json
"Condition": {
  "StringEquals": {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
  }
}
```
Any GitHub repository can assume this role.

**Secure pattern — subject claim required:**
```json
"Condition": {
  "StringLike": {
    "token.actions.githubusercontent.com:sub": "repo:ORG/REPO:ref:refs/heads/main"
  }
}
```

### What to Check in OIDC Trust Policies
1. **`sub` claim validation present?** — Most critical check. Without it, any token from the IdP works.
2. **`sub` scope tight enough?** — `repo:ORG/*` is better than nothing but allows any org repo.
3. **Branch restriction?** — `ref:refs/heads/main` limits to specific branch.
4. **Environment restriction?** — `environment:production` adds another layer.
5. **Multiple IdPs trusted?** — Each one is an attack surface.

### Azure OIDC Federation
Azure Workload Identity Federation for GitHub Actions uses the same trust model. Check `federatedIdentityCredentials` on the App Registration for proper `subject` claim validation.

### CVE-2024-28056 (AWS Amplify)
Same-account exploitation of Amplify's Cognito configuration where OIDC trust relationships allowed overpermissioned role assumption from within the same account without proper validation.

---

## Entra ID Actor Token Vulnerability (2025)

Discovered by Dirk-jan Mollema. Described by Mitiga as "the perfect crime in the cloud."

### Impact
A flaw in Actor Token (on-behalf-of) handling allowed impersonation of **any user in any Entra ID tenant**, including Global Administrators, with:
- **Zero MFA evaluation**
- **Zero Conditional Access evaluation**
- **Zero alerts generated**
- **Zero audit log entries**

### Status
Patched by Microsoft after responsible disclosure. However, this vulnerability demonstrates that even Microsoft's core identity platform can have fundamental authentication bypass flaws.

### Relevance for Analysis
When reviewing Entra ID configurations, this case illustrates why defense-in-depth is essential — no single authentication control should be the sole barrier. Check for:
- Sign-in log gaps that might indicate exploitation
- Unusual token acquisition patterns
- Access from unexpected applications

---

## Real-World Case Study: Midnight Blizzard (APT29) Attack on Microsoft

January 2024 — one of the most significant cloud identity attacks documented.

### Attack Chain
1. **Password spray** against a legacy test tenant (no MFA) using residential proxies to evade IP-based detection
2. **Compromise legacy OAuth application** — test tenant had an app with cross-tenant access to Microsoft's corporate tenant
3. **Create additional malicious OAuth apps** in Microsoft's corporate tenant using compromised app's permissions
4. **Grant `full_access_as_app`** permission to Exchange Online
5. **Exfiltrate emails** from senior leadership including security team communications

### Key Lessons
- **Legacy test environments with OAuth access to production are critical risks**
- Password spray + no MFA + residential proxy = undetectable initial access
- OAuth application permissions can bridge tenant boundaries
- Even Microsoft's own environment was vulnerable to identity-centric attacks

### Detection Indicators
- OAuth app creation by service principals (not interactive users)
- `full_access_as_app` or similar broad API permissions granted
- OAuth apps accessing mail APIs at scale
- Service principal sign-ins from unexpected networks
- Application consent events for high-privilege permissions

---

## GCP Domain-Wide Delegation (DWD) — The GCP Golden SAML

Domain-Wide Delegation is GCP's most powerful identity abuse vector. It allows a GCP Service Account
to impersonate ANY Google Workspace user and access ANY API scope granted in the delegation config.

### How DWD Works
1. A GCP Service Account is created with DWD enabled
2. In Google Workspace Admin Console, the SA's client ID is authorized with specific OAuth scopes
3. The SA can then generate JWTs claiming to be any Workspace user (admin@org.com, ceo@org.com, etc.)
4. The JWT is exchanged for an access token → full API access as that user

### Attack Chain
1. Attacker compromises a SA key or gains `iam.serviceAccounts.getAccessToken` on a DWD-enabled SA
2. Generate JWT with `sub` field set to target user (e.g., `admin@company.com`)
3. Exchange JWT for access token with the authorized scopes
4. Access Gmail, Drive, Calendar, Admin SDK, etc. as the target user
5. No MFA prompt, no Conditional Access, no login event in the user's sign-in log

### Why This Is Equivalent to Golden SAML
- **One credential → impersonate any user** (same as SAML token-signing cert)
- **Bypasses MFA** (SA auth doesn't trigger user MFA)
- **Spans the cloud/SaaS boundary** (GCP → Google Workspace)
- **Persists through password changes** (SA auth is independent of user passwords)
- **Difficult to detect** (appears as service account activity, not user activity)

### Dangerous Scopes to Watch For
- `https://mail.google.com/` → full Gmail access (read, send, delete)
- `https://www.googleapis.com/auth/drive` → full Drive access
- `https://www.googleapis.com/auth/admin.directory.user` → user management
- `https://www.googleapis.com/auth/admin.directory.group` → group management
- `https://www.googleapis.com/auth/calendar` → calendar access

### Detection
- GCP Admin Activity logs show `GenerateAccessToken` events for the SA
- Workspace Admin Audit logs may show API access patterns
- Check: Workspace Admin Console → Security → API Controls → Domain-wide delegation
- Any SA with DWD that also has a downloadable key is a **CRITICAL** finding
- SAs with DWD should have zero user-managed keys and be tightly scoped

### Relevance for Analysis
When reviewing GCP IAM bindings:
- Check if any SA has `iam.serviceAccountKeys.create` on a DWD-enabled SA
- Check if any user has `roles/iam.serviceAccountAdmin` (can enable DWD on SAs)
- Check if `roles/owner` exists (can configure DWD via Workspace Admin Console)
- A SA with DWD + downloadable key = GCP equivalent of exposed AD FS signing certificate
