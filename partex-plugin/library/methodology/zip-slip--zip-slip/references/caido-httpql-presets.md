# Zip Slip — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `zipslip-surface-archive-upload` | Zip Slip Archive Upload Endpoints |
| `zipslip-surface-import-features` | Zip Slip Plugin/Import Features |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `zipslip-detect-archive-with-traversal` | Zip Slip Archive Upload with Traversal Indicators |
| `zipslip-detect-extraction-error` | Zip Slip Extraction Error Disclosure |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-zip-slip-surface` | Zip Slip Surface (Workflow Pre-filter) |

### Active Testing
| Alias | Name |
|-------|------|
| `zipslip-confirm-file-written` | Zip Slip Confirmed File Write via Extraction |

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"zipslip-surface-archive-upload" OR preset:"zipslip-surface-import-features")
```
