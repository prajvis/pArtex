# Account Takeover Overview

ATO = unauthorized access to user accounts via exploitation of auth, session management, or identity verification flaws. Grants full control: access sensitive data, modify credentials, lateral movement to linked services.

## Attack Surface Categories

### 1. Password Reset Flaws

- **Token Leaks** — Reset tokens exposed via referrer headers, API responses, or predictable generation
- **Reset Poisoning** — Host header manipulation redirects reset links to attacker-controlled domains
- **Email Parameter Abuse** — Parameter pollution or injection redirects reset emails to attacker
- **Identity Flaws** — IDOR, username collision, or unicode normalization bypass identity checks

### 2. Web Application Vulnerabilities

- **XSS** — Session cookie theft via XSS in app or subdomains
- **HTTP Request Smuggling** — Request injection to hijack sessions
- **CSRF** — Forced password changes via auto-submitting forms
- **JWT Manipulation** — Editing claims or exploiting weak signatures

### 3. OAuth and SSO Flaws

- **Redirect URI Bypass** — Stealing authorization codes via misconfigured redirect URIs
- **State Parameter Omission** — CSRF against OAuth flow
- **Account Linking Abuse** — Pre-linking attacker identity to victim account
- **Token Reuse** — Replaying access or refresh tokens across contexts

### 4. Session Management Weaknesses

- **Session Fixation** — Forcing known session ID before authentication
- **Cookie Scope Misconfiguration** — Overly broad domain/path attributes exposing cookies
- **Session Non-Invalidation** — Sessions remaining valid after password change or logout

### 5. Logic and Identity Confusion

- **Account Confusion** — Fuzzy matching or normalization allows sign-in as different user
- **Race Conditions** — Concurrent requests bypass single-use token checks
- **Deprovisioned Resource Reuse** — Expired/unclaimed identifiers (emails, subdomains) re-registered to gain access
- **Recovery Mechanism Abuse** — Backup codes, security questions, or recovery flows bypassed or exhausted

## Key Terminology

| Term | Definition |
|------|-----------|
| **ATO** | Account Takeover — gaining unauthorized access to another user's account |
| **Password Reset Token** | One-time code/link used to verify identity during password recovery |
| **Host Header Poisoning** | Modifying HTTP Host header to redirect server-generated links |
| **Parameter Pollution** | Submitting duplicate parameters to override intended values |
| **Username Collision** | Exploiting whitespace handling to create duplicate accounts |
| **Unicode Normalization** | Exploiting character equivalence during string comparison |
| **IDOR** | Insecure Direct Object Reference — accessing resources by manipulating identifiers |
| **Session Fixation** | Setting known session token before login so it remains valid after auth |
| **Pre-ATO** | Establishing foothold in account before victim registers it |

## Common Authentication Endpoints

| Endpoint Pattern | Purpose |
|-----------------|---------|
| `/login`, `/signin` | User authentication |
| `/register`, `/signup` | Account creation |
| `/forgot-password`, `/reset` | Password reset initiation |
| `/reset-password?token=` | Password reset completion |
| `/api/changepass`, `/api/change-password` | Authenticated password change |
| `/api/user/profile` | Profile/account management |
| `/oauth/authorize`, `/oauth/token` | OAuth authorization and token exchange |
| `/saml/acs` | SAML assertion consumer service |
| `/api/mfa`, `/api/2fa` | MFA verification |

## References

- [PayloadsAllTheThings - Account Takeover](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Account%20Takeover/README.md)
- [10 Password Reset Flaws](https://anugrahsr.github.io/posts/10-Password-reset-flaws/)
- [Broken Cryptography & Account Takeovers](https://speakerdeck.com/harshbothra/broken-cryptography-and-account-takeovers)
