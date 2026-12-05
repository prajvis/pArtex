# Cross Site Leaks — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `xsleak-surface-frameable` | XS-Leak: Frameable State-Dependent Endpoints |
| `xsleak-surface-timing` | XS-Leak: Slow Response Timing Candidates |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `xsleak-detect-cache-cors` | XS-Leak: CORS Wildcard Without Cache Control |
| `xsleak-detect-iframe-resizer` | XS-Leak: iFrame-Resizer Library |

### Exploitability Signal
| Alias | Name |
|-------|------|
| `xsleak-detect-no-coop` | XS-Leak: Missing COOP Header |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-cross-site-leak-surface` | Cross-Site Leak Surface (Workflow Pre-filter) |
| `wf-postmessage-handler` | postMessage Handler Scanner (Workflow Pre-filter) |
