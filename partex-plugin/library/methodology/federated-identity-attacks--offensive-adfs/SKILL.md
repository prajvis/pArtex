---
name: offensive-adfs
description: "ADFS and federated identity attacks: Golden SAML (token-signing cert forge), ADFS service account/DLC dumps, WS-Fed/SAML endpoint abuse, federation trust backdoors, hybrid Entra federated domain takeover notes. Use when ADFS or similar on-prem STS is in scope. Trigger: ADFS, Golden SAML, token-signing certificate, WS-Federation, federated domain."
---

# ADFS / Federated IdP Abuse

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

ADFS signs SAML/WS-Fed tokens for cloud and SaaS — steal signing material and mint identities.

## Quick Workflow

1. Find ADFS hosts (`adfs/ls`, federation metadata)
2. After DA/local admin on ADFS: export token-signing cert / DKM
3. Forge SAML (Golden SAML) for cloud apps / Entra federated domains
4. Test RelayState / wreply open redirects on ADFS endpoints
5. Document cert rotation requirements for recovery

---

## Golden SAML sketch

```powershell
# On ADFS (authorized): export Token Signing certificate
# AADInternals / ADFSDump-class tooling
New-AADIntSAMLToken -ImmutableID '<b64>' -Issuer 'http://sts.../adfs/services/trust'   -PfxFileName token-signing.pfx
```

ImmutableID usually from on-prem `ms-DS-ConsistencyGuid` / `objectGUID` mapping used by sync.

---

## Other checks

| Check | Why |
|-------|-----|
| Federation metadata XML | Endpoints, certs, claims |
| Service account / gMSA | Kerberoast / lateral |
| `wreply` / RelayState | Open redirect → token theft |
| Extraneous IdP trusts | Backdoor federation |

Cross-link XML/SAML crypto bugs: `offensive-saml`. Entra hybrid: `offensive-entra-id`.

---

## Detection / Defender View

- Protect ADFS as Tier 0; monitor signing cert export; short SAML token lifetimes; disable unused endpoints

## Key References

- HackTricks AD hybrid / Golden SAML notes; cloud.hacktricks.wiki ADFS
- Related: `offensive-saml`, `offensive-entra-id`, `offensive-active-directory`
