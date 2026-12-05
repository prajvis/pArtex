# Server-Side Parameter Pollution Surface

**ID:** `hunt-sspp-surface`
**Category:** Request Manipulation (Derived)
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies surface indicators for Server-Side Parameter Pollution (SSPP) — an attack class where a frontend server forwards user-supplied parameters to an internal API, and an attacker injects additional query metacharacters (`%26`, `%23`, `%3d`) to manipulate the internal API call. Distinct from HPP (which detects duplicate parameters in a single request layer); SSPP targets the boundary between the public-facing server and its internal API backend. See `skills/server-side-parameter-pollution/`.

## Detection criteria

**A) Internal parameter disclosure in errors (400/422 responses):**
- Response body reveals an internal API parameter name not present in the original request (e.g. `"unknown parameter: internalId"`, `"invalid value for publicProfile"`)
- Generic internal API contract disclosure: `"missing required parameter"`, `"required field missing"`, `"invalid parameter"`, `"unexpected parameter"`

**B) Parameter echo anomalies:**
- Response body reflects a URL-encoded metacharacter from a request parameter value in its decoded form, confirming the backend forwarded the value unescaped (e.g. request has `user=peter%23foo`, response body contains `peter#foo`)

**C) SSPP probe patterns in requests:**
- Parameter values containing URL-encoded query metacharacters: `%26` (&), `%23` (#), `%3d` (=)
- Double-encoded metacharacters: `%2526`, `%2523`, `%253d`
- URL-encoded path traversal sequences in parameter values (REST path pollution)

## Signal output

- **Title:** `DETECT: SSPP Internal Parameter Disclosure` / `DETECT: SSPP Internal API Contract Leak` / `DETECT: SSPP Parameter Echo Anomaly` / `DETECT: SSPP Probe Patterns in Request`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-sspp:<host>:<path>:<slug>`

## False positive rate

**Low-Medium** — Internal parameter disclosure findings (High confidence) have a low false positive rate since they identify parameters not submitted by the client. Probe pattern detection (Medium confidence) may flag legitimate URL-encoded values in application parameters; correlate with error responses for stronger signals.

## Next steps

1. Inject `%26newparam=value` into parameter values and observe whether the server processes an additional parameter
2. Try `%23fragment` injection to truncate the internal API query string
3. Test double-encoding (`%2526`) when the frontend decodes once before forwarding
4. Compare the internal parameter names disclosed in errors against the submitted parameter schema to identify hidden API fields

## Community workflow overlap

**hunt-hpp-surface** — No overlap. HPP detects duplicate parameter names within a single request (one-layer attack). SSPP targets the forwarding boundary between layers — an entirely different attack class and detection mechanism.
