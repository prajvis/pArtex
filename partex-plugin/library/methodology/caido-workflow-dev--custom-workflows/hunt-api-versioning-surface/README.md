# API Versioning Surface

**ID:** `hunt-api-versioning-surface`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Identifies old API versions still accessible in production, deprecated API endpoints, and API version disclosure via response headers. Older API versions frequently have weaker security controls, missing authentication, or deprecated endpoints that bypass newer protections. See `skills/api-key-leaks/`.

## Detection criteria

- Request path contains version patterns (`/v1/`, `/v2/`, `/api/v1/`) with successful response codes
- Response headers include `X-API-Version` or `API-Version` disclosing exact version
- Response body contains `"deprecated": true` or `"sunset"` fields
- Response headers include `X-API-Deprecated` or `Sunset` deprecation signals

## Signal output

- **Title:** `DETECT: Old API Version Active (v1)` / `DETECT: API Version Header Disclosed` / `DETECT: Deprecated API Endpoint` / `DETECT: Deprecated API Header`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-api-versioning:<host>:<path>:<slug>`

## False positive rate

**Medium** -- Version 1 and 2 APIs may be the current version for some applications. The deprecated indicators are more reliable signals.

## Next steps

Enumerate other API versions by modifying the version segment in the URL path. Compare authentication requirements, available endpoints, and security headers between versions. Test if older versions bypass rate limits or authorization checks present in newer versions.

## Community workflow overlap

None.
