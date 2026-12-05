# Cross Site Request Forgery — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `csrf-surface-hotw` | CSRF: HTML-Over-The-Wire Frameworks |
| `csrf-surface-method-override` | CSRF: Method Override Parameters |
| `csrf-surface-state-get` | CSRF: State-Changing GET Requests |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `csrf-detect-missing-token` | CSRF: Missing Token on State-Changing POST |
| `csrf-surface-samesite-absent` | CSRF: Session Cookies Without SameSite |

### Exploitability Signal
| Alias | Name |
|-------|------|
| `csrf-detect-json-textplain` | CSRF: JSON API Accepting text/plain |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-csrf-surface-mapper` | CSRF Surface Mapper (Workflow Pre-filter) |

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"csrf-detect-missing-token" OR preset:"csrf-surface-state-get")
```
