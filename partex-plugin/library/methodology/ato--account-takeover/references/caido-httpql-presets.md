# Account Takeover — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `ato-surface-auth-endpoints` | ATO: Auth Endpoint Surface |
| `ato-surface-password-reset` | ATO: Password Reset Flows |
| `ato-surface-sso-oauth` | ATO: SSO/OAuth Surface |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `ato-detect-api-overexposure` | ATO: API Data Over-Exposure |
| `ato-detect-host-header-reflection` | ATO: Host Header Reflection |
| `ato-detect-token-in-response` | ATO: Token Leaked in Response |
| `ato-detect-weak-session-flags` | ATO: Weak Session Cookie Flags |

### Exploitability Signal
| Alias | Name |
|-------|------|
| `ato-confirm-csrf-missing` | ATO: CSRF Missing on Auth Actions |
| `ato-confirm-param-pollution` | ATO: Reset Parameter Pollution |

### Interesting Traffic
| Alias | Name |
|-------|------|
| `ato-flag-invitation-flows` | ATO: Invitation & Linking Flows |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-account-takeover-surface` | Account Takeover Surface (Workflow Pre-filter) |
| `wf-password-credential-response` | Password / Credential in Response (Workflow Pre-filter) |

## Orphan Aliases (Flag for Review)

These aliases appear in prior README revisions but are NOT defined in `caido/custom-httpql-presets/presets.json`. Likely renamed, removed, or planned-but-unauthored. Verify and remove from README if obsolete, or add to `presets.json` if intended.

- `ato-flag-identity-provider-traffic`
- `flag-identity-provider-traffic`

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"ato-detect-token-in-response" OR preset:"ato-detect-api-overexposure")
```
