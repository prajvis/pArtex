---
name: offensive-sccm
description: "SCCM/MECM attack paths in AD environments: site recon, management point/network access account creds, PXE/task sequence secrets, relay to SCCM HTTP, lateral via client push / NAA. Use when ConfigMgr infrastructure is present. Trigger: SCCM, MECM, NAA, management point, PXE, SharpSCCM, sccmhunter."
---

# SCCM / MECM Abuse

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

SCCM often holds privileged Network Access Accounts, deployment credentials, and relayable HTTP roles.

## Quick Workflow

1. Find SCCM servers (SPN, LDAP, BloodHound, sccmhunter)
2. Enum management points / distribution points / SMS providers
3. Hunt NAA / task sequence / PXE credentials
4. Relay or abuse client-push / MP HTTP if signing weak
5. Pivot creds into AD DA paths

---

## High-signal checks

```bash
# Discovery hints
nxc ldap dc -u user -p pass -M sccm
# Community tools (engagement-approved): SharpSCCM, sccmhunter, MalSCCM
```

| Asset | Why it matters |
|-------|----------------|
| Network Access Account | Often domain join / share access — may be overprivileged |
| Task sequence / PXE media | May embed domain creds |
| Management Point | HTTP auth relay / policy request abuse classes |
| Client push accounts | Lateral with install rights |

See HT SCCM pages for current relay/SQL policy secret techniques; validate against target version.

---

## Detection / Defender View

- Least-priv NAA; harden MP auth; monitor unusual policy/client registration

---

## Engagement Cheatsheet

```text
1) Locate SCCM site/MP
2) Extract NAA/TS secrets
3) Relay/abuse MP if exposed → AD pivot
```

## Key References

- HackTricks: `windows-hardening/active-directory-methodology/`
- Related: `offensive-active-directory` (index), sibling AD skills
- HT: `sccm-management-point-relay-sql-policy-secrets.md`
