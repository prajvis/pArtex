# Google API Attack Surface Mapper

**ID:** `hunt-google-api-attack-surface`
**Category:** Cloud & Infrastructure
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Inventories Google API authentication primitives observed in proxied traffic and emits one finding per primitive type per host+path. The findings together map the auth chain the target product uses, which is the prerequisite for further probing.

Primitives detected:

| Primitive | Where | Fires on |
|-----------|-------|----------|
| `X-Goog-Api-Key: AIza...` header | Request | Header present, value matches `AIza[0-9A-Za-z_-]{35}` |
| `?key=AIza...` query param | Request | Query string contains `key=AIza...` |
| `Authorization: SAPISIDHASH ...` (and 1P/3P/OriginalAccount variants) | Request | Header matches `SAPISID(1P\|3P)?HASH\s` |
| `Authorization: Bearer ya29....` | Request | Bearer token matches `ya29.*` |
| `Authorization: Bearer 1//...` | Request | Refresh-token leaked in Authorization (high-severity misconfig) |
| `X-Goog-Spatula: ...` | Request | Header present, ≥20 bytes |
| `clients6.google.com` host | Request | Host matches `*.clients6.google.com` |
| `sandbox.googleapis.com` host | Request | Host matches `*.sandbox.googleapis.com` |
| `-pa.googleapis.com` / `-android.googleapis.com` | Request | Host matches `*-pa.googleapis.com` or `*-android.googleapis.com` |
| `Www-Authenticate: ... insufficient_scope ... scope="..."` | Response | Response leaks required OAuth scopes |

## Detection criteria

- Host is a Google-owned domain (`*.googleapis.com`, `*.google.com`, `*.youtube.com`, `*.gmail.com`, `*.android.com`, `*.chromium.org`, `*.withgoogle.com`, `*.googleusercontent.com`, `*.clients6.google.com`, `*.googleadservices.com`, `*.doubleclick.net`)
- Response body ≤ 500KB
- One or more primitives match in the request or response

## Signal output

- **Title:** `DETECT: Google <primitive name>` (one per primitive observed)
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-google-api-attack-surface:<host>:<path>:<slug>`
  - Slugs: `apikey-header`, `apikey-query`, `sapisidhash-auth`, `bearer-ya29`, `bearer-refresh`, `spatula-header`, `host-clients6`, `host-sandbox`, `host-pa-android`, `wwwauth-scope-leak`

API key values are masked (`AIzaSyDUMMY00...000`) to keep findings safe to share.

## False positive rate

**Low** — every detection is a precise pattern match against well-defined Google primitives, scoped to Google-owned hosts. The only borderline case is the Bearer-token detection on third-party sites that happen to embed Google OAuth — but the Google-host filter eliminates that.

## Next steps

For each unique `<host, primitive>` finding:

1. **API key found** — fetch the discovery document on `<host>` and on its `clients6` / `sandbox` / `-pa` / `-android` siblings; diff the method lists; pick high-value candidates. See `skills/google-discovery-documents/`.
2. **SAPISIDHASH found** — combine cookies + key + SAPISIDHASH to replay any internal API method; the JS does not call most of them. See `skills/google-api-authentication/references/web-auth-sapisidhash.md`.
3. **Bearer token found** — validate scopes via `oauth2.googleapis.com/tokeninfo`; if 403 hit, parse `Www-Authenticate` for required scopes and re-mint.
4. **Spatula found** — decode with `spatula-decode.py`; consider forging with a more privileged package's signing-cert SHA1 to access restricted APIs.
5. **Internal host found** — fetch discovery and probe with the right primitive combo for that host family.
6. **Scope leak found** — extract the leaked scopes; mint a new bearer with those scopes; retry the failed call.

## Community workflow overlap

**`hunt-api-key-detector`** — complements; that workflow surfaces leaked API keys generally (any provider, any context). This workflow specifically maps Google auth-primitive landscape per Google host, with Google-specific next steps and finding context.

## Related

- Skill: `skills/google-api-authentication/`
- Sibling workflow: `hunt-google-discovery-surface`, `hunt-google-protojson-error-oracle`
- HTTPQL presets: `gauth-detect-api-key`, `gauth-detect-sapisidhash`, `gauth-detect-bearer`, `gauth-detect-spatula`, `gauth-detect-scope-leak`
- Workflow pre-filter preset: `wf-google-api-attack-surface`
