# Dangling Tenant Domain via Deprovisioned Account
## Overview

Cloud IdPs set deprovisioned user email to `unknown@<tenant-identifier>.com` instead of nulling. If domain unregistered, attacker claims it → receives all email to that tenant's deprovisioned accounts (password resets, MFA enrollment, SSO invitations).

Same class: SPF/MX records and OAuth redirect URIs referencing decommissioned domains.

## Indicators of Vulnerability

- Deprovisioned email addresses follow predictable pattern referencing tenant/org identifier (e.g., `unknown@<tenant-guid>.com`)
- Domain embedded in placeholder email has no WHOIS registration or live DNS
- Legacy SSO configs, distribution lists, or SPF/MX records referencing decommissioned domains
- Former OAuth/OIDC redirect URIs pointing to no-longer-owned domains
- Directory leaks or email headers exposing deprovisioned addresses with synthetic domain pattern

## Exploitation Methodology
1. **Identify deprovisioned email placeholders** — Via directory leaks, data exports, calendar metadata, or email headers. Patterns:
 - `unknown@af4716f4-406e-409b-acc1-b8bf9efe83fa.com`
 - `unknown@contoso-legacy.example.com`
2. **Extract domain** — Parse domain from placeholder.
3. **Check registration/DNS status:**
   ```bash
   whois af4716f4-406e-409b-acc1-b8bf9efe83fa.com
   # "No match for domain" → unregistered

   dig MX af4716f4-406e-409b-acc1-b8bf9efe83fa.com
   # NXDOMAIN → no email infrastructure
   ```
4. **Register domain and configure mail receipt** — Set up catch-all mailbox capturing all inbound email regardless of local part.
5. **Receive inbound email** — Meeting invitations, business threads, password reset links, MFA enrollment URLs, SSO invitations.
6. **Audit additional surfaces:**
   ```bash
   dig TXT target.example.com | grep "v=spf1"
   # Check each included domain for active registration

   curl https://target.example.com/.well-known/openid-configuration | jq '.authorization_endpoint'
   # Check each URI's domain
   ```

## Example Requests and Responses

```bash
# Enumerate deprovisioned user email domains
# Pattern: unknown@<uuid>.com

whois af4716f4-406e-409b-acc1-b8bf9efe83fa.com
# "No match for domain AF4716F4-406E-409B-ACC1-B8BF9EFE83FA.COM." → unregistered

dig ANY af4716f4-406e-409b-acc1-b8bf9efe83fa.com
# Status: NXDOMAIN → safe to register

# After registering, configure catch-all MX:
# af4716f4-406e-409b-acc1-b8bf9efe83fa.com.  MX  10  mail.attacker.example.com.

dig MX af4716f4-406e-409b-acc1-b8bf9efe83fa.com
# Should return attacker's mail server
```

```bash
# Enumerate legacy domains in SPF records
dig TXT target.example.com | grep "v=spf1"
# e.g.: v=spf1 include:oldmailprovider.example.com ~all
# Check if oldmailprovider.example.com still registered by target

# Enumerate OAuth redirect URIs
curl https://target.example.com/.well-known/openid-configuration | jq '.authorization_endpoint'
```

## Validation and Impact Demonstration

**Confirm:** Register unregistered domain, set up catch-all mailbox. Verify DNS propagation with `dig MX`. Send test email → confirm receipt on attacker mail server.
**Evidence:** Wait for inbound email — meeting invitations, business comms, or system notifications as impact evidence.
**PoC:** Present received email addressed to synthetic placeholder from legitimate internal sender or system.

## Key Takeaways

- Deprovisioning must null email fields or use org-controlled domains — not synthetic identifier-based domains.
- Synthetic placeholder domains are predictable — orgs should proactively register any domain their IdP may generate.
- SPF records, MX records, OAuth redirect URIs, and OIDC docs all worth auditing for lapsed domains.
- OAuth `redirect_uri` domains equally sensitive — lapsed redirect domain enables authorization code interception.

## Real-World Example

Azure AD observed setting deprovisioned user email to `unknown@<tenant-guid>.com`. UUID v4 format `.com` registrations rarely claimed → frequently unregistered and claimable. Pattern predictable from any leaked email header or calendar invitation.
