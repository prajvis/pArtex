# Hidden Parameters — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `hidparam-surface-debug` | Hidden Params: Debug and Admin Parameter Indicators |
| `hidparam-surface-override-hdrs` | Hidden Params: URL/Method Override Headers |
| `hidparam-surface-verb-tamper` | Hidden Params: 405 Method Not Allowed Responses |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `hidparam-detect-unknown-param` | Hidden Params: Unknown Parameter Error Responses |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-hidden-parameter-surface` | Hidden Parameter Surface (Workflow Pre-filter) |

## Orphan Aliases (Flag for Review)

These aliases appear in prior README revisions but are NOT defined in `caido/custom-httpql-presets/presets.json`. Likely renamed, removed, or planned-but-unauthored. Verify and remove from README if obsolete, or add to `presets.json` if intended.

- `detect-response-schema-change`
- `hidparam-detect-schema-change`

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"hidparam-detect-unknown-param" OR preset:"hidparam-surface-debug")
```
