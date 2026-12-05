# JSON Web Token — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `jwt-surface-jwks-endpoints` | JWT: JWKS & Key Endpoints |
| `jwt-surface-token-usage` | JWT: Token Usage |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `jwt-detect-alb-oidc-header` | JWT: AWS ALB OIDC Headers |
| `jwt-detect-token-in-response` | JWT: Token Leaked in Error/Response |
| `jwt-detect-weak-claims` | JWT: Privilege Claims in Tokens |

### Exploitability Signal
| Alias | Name |
|-------|------|
| `jwt-confirm-header-params` | JWT: Injectable Header Parameters |

### Interesting Traffic
| Alias | Name |
|-------|------|
| `jwt-flag-refresh-flow` | JWT: Token Refresh Flows |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-jwt-weakness-analyzer` | JWT Weakness Analyzer (Workflow Pre-filter) |

## Orphan Aliases (Flag for Review)

These aliases appear in prior README revisions but are NOT defined in `caido/custom-httpql-presets/presets.json`. Likely renamed, removed, or planned-but-unauthored. Verify and remove from README if obsolete, or add to `presets.json` if intended.

- `confirm-framework-defaults`
- `jwt-confirm-framework-defaults`

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"jwt-surface-token-usage" AND preset:"jwt-detect-weak-claims")
```
