# Reverse Proxy Misconfiguration — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `revproxy-detect-proxy-headers` | Reverse Proxy Fingerprint Headers |
| `revproxy-surface-restricted` | Proxy-Restricted Endpoints (403/401) |
| `revproxy2-surface-h2h3` | Reverse Proxy: HTTP/2 and HTTP/3 Support |
| `revproxy2-surface-xss-sub` | Reverse Proxy: XSS Indicators on Subdomain Traffic |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `revproxy-confirm-acl-bypass` | Successful ACL Bypass (403-to-200) |
| `revproxy-detect-esi-injection` | ESI Injection Probes |
| `revproxy-detect-ip-acl-bypass` | IP ACL Bypass Header Injection |
| `revproxy-detect-path-traversal` | Proxy Path Traversal Bypass Attempts |
| `revproxy2-detect-wildcard` | Reverse Proxy: Wildcard TLS Certificate |

### Exploitability Signal
| Alias | Name |
|-------|------|
| `revproxy-detect-waf-bypass` | WAF Bypass via URL Encoding Differentials |
| `revproxy-flag-host-manipulation` | Host Header Manipulation for Misrouting |
| `revproxy2-detect-first-req` | Reverse Proxy: Cross-Subdomain Response Mismatch |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-reverse-proxy-misconfig` | Reverse Proxy Misconfiguration (Workflow Pre-filter) |

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"revproxy-detect-ip-acl-bypass" OR preset:"revproxy-detect-path-traversal")
```
