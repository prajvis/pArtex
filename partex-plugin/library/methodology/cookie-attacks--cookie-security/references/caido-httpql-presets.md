# Cookie Security — HTTPQL Filter Presets

Filter presets relevant to this skill. Reference by alias in any HTTPQL query: `preset:"<alias>"`.

**Parent skill:** [`../SKILL.md`](../SKILL.md)
**Canonical source:** [`caido/custom-httpql-presets/presets.json`](../../../caido/custom-httpql-presets/presets.json) — imported into Caido at boot via `caido/scripts/import-presets.ts`.

## Presets

### Attack Surface
| Alias | Name |
|-------|------|
| `cookie-surface-tossing` | Cookie: Domain-Scoped Cookie Tossing Surface |

### Vulnerability Indicator
| Alias | Name |
|-------|------|
| `cookie-detect-no-httponly` | Cookie: Missing HttpOnly on Session Cookies |
| `cookie-detect-no-secure` | Cookie: Missing Secure Flag on HTTPS Sessions |
| `cookie-detect-samesite-none` | Cookie: SameSite=None |

### Exploitability Signal
| Alias | Name |
|-------|------|
| `cookie-detect-samesite-lax` | Cookie: SameSite=Lax on State-Changing Endpoints |

### Workflow Prefilter
| Alias | Name |
|-------|------|
| `wf-cookie-scope-creep` | Cookie Scope Creep Detector (Workflow Pre-filter) |
| `wf-session-cookie-analyzer` | Session Cookie Analyzer (Workflow Pre-filter) |

## Orphan Aliases (Flag for Review)

These aliases appear in prior README revisions but are NOT defined in `caido/custom-httpql-presets/presets.json`. Likely renamed, removed, or planned-but-unauthored. Verify and remove from README if obsolete, or add to `presets.json` if intended.

- `detect-missing-secure-flag`
- `surface-reflected-cookie-params`
