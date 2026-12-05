# DOM Clobbering — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `domclob-surface-html-injection` | HTML Injection Points |
| `domclob-surface-strict-dynamic-csp` | Strict-Dynamic CSP with Nonce |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `domclob-detect-dompurify` | DOMPurify Sanitizer Detected |
| `domclob-detect-global-access` | DOM Global Variable Access Patterns |

### Exploitability Signal
| Alias | Name |
|-------|------|
| `domclob-confirm-id-name-attrs` | Clobberable ID/Name Attributes |
| `domclob-flag-postmessage-sink` | postMessage with innerHTML Sink |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-dom-clobbering-surface` | DOM Clobbering Surface (Workflow Pre-filter) |

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"domclob-surface-html-injection" OR preset:"domclob-detect-dompurify")
```
