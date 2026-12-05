# CSP Bypass — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `csp-surface-framework-gadgets` | CSP Framework Script Gadget Libraries |
| `csp-surface-jsonp-endpoints` | CSP JSONP Callback Endpoints |
| `csp-surface-meta-csp` | CSP via Meta Tag |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `csp-detect-missing-directives` | CSP Missing Critical Directives |
| `csp-detect-report-only` | CSP Report-Only Mode |
| `csp-detect-weak-policy` | CSP Weak Policy Directives |

### Exploitability Signal
| Alias | Name |
|-------|------|
| `csp-confirm-nonce-static` | CSP Static Nonce Reuse |
| `csp-confirm-policy-injection` | CSP Directive Injection |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-csp-analyzer` | CSP Analyzer (Workflow Pre-filter) |

## Orphan Aliases (Flag for Review)

These aliases appear in prior README revisions but are NOT defined in `caido/custom-httpql-presets/presets.json`. Likely renamed, removed, or planned-but-unauthored. Verify and remove from README if obsolete, or add to `presets.json` if intended.

- `hunt-csp-analyzer`

## Combining Presets
```httpql
preset:"in-scope" AND (preset:"csp-detect-weak-policy" OR preset:"csp-surface-jsonp-endpoints")
```

## Related Workflows

These Caido passive detection workflows provide complementary automated analysis:

| Workflow | Purpose |
|----------|---------|
| `hunt-csp-analyzer` | Passive workflow that analyzes CSP weaknesses |

The presets in this folder surface traffic for manual review, while the workflows automatically create findings in Caido's Findings tab.
