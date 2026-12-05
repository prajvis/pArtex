# Denial Of Service — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `dos-surface-chunked` | DoS Chunked Transfer Encoding |
| `dos-surface-file-uploads` | DoS File Upload Endpoints |
| `dos-surface-graphql` | DoS GraphQL Endpoints |
| `dos-surface-large-requests` | DoS Large Request Bodies |
| `dos-surface-markdown` | DoS Markdown Rendering Endpoints |
| `dos-surface-pagination` | DoS Unbounded Pagination |
| `dos-surface-xml-endpoints` | DoS XML/SOAP Endpoints |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `dos-detect-cookie-bombing` | DoS: Cookie Bombing (Oversized Set-Cookie) |
| `dos-detect-oom-indicators` | DoS OOM/Crash Indicators |
| `dos-detect-server-errors` | DoS Server Error Responses |
| `dos-detect-slow-responses` | DoS Slow Response Detection |

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"dos-detect-slow-responses" OR preset:"dos-detect-server-errors")
```
