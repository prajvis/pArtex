# Mass Assignment Indicator

**ID:** `hunt-mass-assignment-indicator`
**Category:** Access Control
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies mass assignment attack surface by analyzing write requests (`POST`, `PUT`, `PATCH`) for privilege-escalation fields and comparing request bodies against response bodies to find injectable fields. Produces two finding types: "Request Surface" when privilege fields are already present in the request body, and "Response Surface" when privilege fields appear in the response but not in the request, indicating server-side model fields that may accept client-supplied values. See `skills/mass-assignment/`.

## Detection criteria

- Only triggers on `POST`, `PUT`, `PATCH` methods
- Parses JSON request bodies (top-level + one nesting level) and form-encoded bodies (including Rails bracket notation like `user[role]`)
- Checks for privilege fields: `role`, `admin`, `is_admin`, `isAdmin`, `is_superuser`, `permissions`, `group`, `scope`, `privilege`, `access_level`, `verified`, `is_verified`, `active`, `confirmed`, `balance`, `credits`, `plan`, `tier`, `status`, `owner_id`, `organization_id`, `tenant_id`, `is_premium`, `subscription`
- **Request Surface**: privilege fields found in the request body
- **Response Surface**: privilege fields in the JSON response that are absent from the request body (injection candidates)
- Skips binary content types and multipart form data

## Signal output

- **Title:** `DETECT: Mass Assignment Request Surface (...)` / `DETECT: Mass Assignment Response Surface (...)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-mass-assignment-indicator:<host>:<method>:<path>:<slug>`

## False positive rate

**Low-Medium** — Request surface findings are high confidence since the application is already accepting privilege-related field names in write requests. Response surface findings may flag fields that are read-only on the server side, but they reliably identify candidates worth testing. Status and plan fields may appear in non-privilege contexts.

## Next steps

For request surface findings, modify the privilege field values (e.g., `"role": "admin"`, `"is_superuser": true`) and observe if the server applies the changes. For response surface findings, add the missing fields to the request body with escalated values and check if the response reflects the modification. Test with both authenticated and unauthenticated sessions.

## Community workflow overlap

**gap-sus-params** — The community workflow flags suspicious query parameters in requests. This workflow focuses specifically on write request bodies (JSON and form-encoded), targets privilege-escalation field names, and cross-references request fields against response fields to identify mass assignment injection candidates.
