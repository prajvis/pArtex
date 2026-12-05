# Tabnabbing — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `tabnab-surface-ugc-links` | Tabnabbing: User Content Areas with External Links |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `tabnab-detect-no-noopener` | Tabnabbing: target=_blank Without noopener |
| `tabnab-detect-window-open` | Tabnabbing: window.open Without noopener |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-tabnabbing-surface` | Tabnabbing Surface (Workflow Pre-filter) |
