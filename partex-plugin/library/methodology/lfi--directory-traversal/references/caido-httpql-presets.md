# Directory Traversal — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `dirtraversal-surface-download-endpoints` | Directory Traversal Download Endpoints |
| `dirtraversal-surface-file-params` | Directory Traversal File Parameters |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `dirtraversal-detect-encoded-bypass` | Directory Traversal Encoded Bypass Attempts |
| `dirtraversal-detect-sensitive-file-leak` | Directory Traversal Sensitive File Content in Response |
| `dirtraversal-detect-traversal-payload` | Directory Traversal Payloads in Requests |

### Exploitability Signal
| Alias | Name |
|-------|------|
| `dirtraversal-flag-write-endpoint` | Directory Traversal File Write Endpoints |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-path-traversal-indicators` | Path Traversal Indicators (Workflow Pre-filter) |

### Active Testing
| Alias | Name |
|-------|------|
| `dirtraversal-confirm-file-read` | Directory Traversal Confirmed File Read |

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"dirtraversal-detect-traversal-payload" OR preset:"dirtraversal-detect-sensitive-file-leak")
```
