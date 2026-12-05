# HTTP Parameter Pollution Surface

**ID:** `hunt-hpp-surface`
**Category:** SSRF & Request Manipulation
**Kind:** Passive
**Colour:** `#6b7280`

## What it detects

Identifies requests with duplicate parameter names in query strings or POST bodies, and parameters that appear in both the query string and POST body simultaneously. Different server frameworks handle duplicate parameters differently (first occurrence, last occurrence, array, comma-joined), creating opportunities for HTTP Parameter Pollution attacks. See `skills/http-parameter-pollution/`.

## Detection criteria

- Duplicate parameter names in query string (same name appears 2+ times)
- Duplicate parameter names in form-urlencoded POST body
- Same parameter name appearing in BOTH query string AND POST body (query+body pollution)
- Case-insensitive parameter name matching

## Signal output

- **Title:** `DETECT: Duplicate Query Parameters` / `DETECT: Duplicate Body Parameters` / `DETECT: Query+Body Parameter Pollution`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-hpp:<host>:<path>:<slug>`

## False positive rate

**Low-Medium** — Duplicate query parameters are uncommon in normal application usage but can appear in legitimate array-style inputs. Query+body overlap is a stronger signal. The structural nature of the detection (parameter duplication vs parameter name matching) makes false positives less likely than name-based heuristics.

## Next steps

Test by adding or modifying duplicate parameters to observe how the server handles them. Try different values for each duplicate to see which one the server uses. Combine with other attacks (e.g., IDOR, access control bypass) where HPP can change the target of an operation.

## Community workflow overlap

**gap-sus-params** — No overlap. The community workflow identifies suspicious parameter names based on curated lists. This workflow detects structural parameter duplication regardless of the parameter name.
