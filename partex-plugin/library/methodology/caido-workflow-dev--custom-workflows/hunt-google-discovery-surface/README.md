# Google Discovery Document Surface

**ID:** `hunt-google-discovery-surface`
**Category:** Cloud & Infrastructure
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Three high-value Google API surface signals:

1. **Discovery document fetches** (`/$discovery/rest`) — when traffic includes a fetch of a discovery document, the workflow parses the response, counts the exposed methods, and surfaces the doc as a baseline for surface diffing. Detects the "[PRIVATE API]" marker in the doc description (`go/<name>` notation, `Private API for ...` strings).
2. **Visibility-label query parameters** (`?labels=PANTHEON`, `?labels=INTERNAL`, etc.) — labels are feature flags that expand the API surface but are NOT access-controlled. Each unique label observed is surfaced as a candidate for label-variant expansion testing.
3. **Proto-over-HTTP RPC endpoints** (`/$rpc/<service>/<method>`) — these reveal the proto package and service name, which can be cross-referenced against the public [`googleapis/googleapis`](https://github.com/googleapis/googleapis) GitHub org for full proto definitions.

## Detection criteria

- Host is a Google-owned domain (`*.googleapis.com`, `*.google.com`, `*.youtube.com`, `*.gmail.com`, `*.android.com`, `*.chromium.org`, `*.withgoogle.com`, `*.googleusercontent.com`, `*.clients6.google.com`, `*.googleadservices.com`)
- Response body ≤ 2MB (discovery docs can be hundreds of KB)
- One or more of:
  - URL path matches `/$discovery/rest` (or `%24discovery/rest`)
  - Query string matches `(?:^|&)labels=([A-Za-z0-9_,]+)`
  - URL path matches `/$rpc/<package>.<Service>/<Method>` (or `%24rpc/...`)

## Signal output

- **Title:** `DETECT: Google <signal name>` (per detection)
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-google-discovery-surface:<host>:<path>:<slug>`
  - Slugs: `discovery-fetch`, `label-<label-value>`, `rpc-endpoint`

For discovery fetches, the description includes:
- Doc title and description (parsed from the JSON response)
- Method count
- Whether the doc is marked private
- Recommended host-family expansions (`clients6`, `sandbox`, `-pa`)
- Recommended label expansions

For label hits:
- The exact label value
- Recommendation to fetch discovery with/without the label and diff
- Alternative label names to try

For RPC endpoints:
- The protobuf service name and method
- Pointer to GitHub cross-reference and the ProtoJSON error-oracle workflow

## False positive rate

**Low** — all three patterns are specific to Google's API URL conventions. The Google-host filter eliminates third-party traffic that happens to use similar URL fragments.

## Next steps

For discovery fetches:
1. Save the discovery JSON. Diff method IDs against URL paths the JS calls on the same host. The delta is untested attack surface.
2. Run `scripts/fetch-discovery-doc.sh` (in `skills/google-discovery-documents/`) for sibling-host enumeration.
3. Try labeled variants of the same fetch.

For label hits:
1. Re-fetch the discovery document with the label appended and diff.
2. Try alternate labels: `PANTHEON`, `INTERNAL`, `GAS`, `GMAIL`, `ALPHA`, `BETA`, `PARTNER`.

For RPC endpoints:
1. Look up `<service>` in [`googleapis/googleapis`](https://github.com/googleapis/googleapis) — public proto definitions reveal the full method surface and request/response schemas.
2. For `google.internal.*` packages (not public), use `req2proto` against the ProtoJSON sibling endpoint.
3. Pair with `hunt-google-protojson-error-oracle` workflow output to map request schemas via the error oracle.

## Community workflow overlap

**none** — no community or OpenHunt workflow detects discovery-document fetches, visibility-label gating, or Proto-over-HTTP `$rpc` endpoints.

## Related

- Skill: `skills/google-discovery-documents/`
- Sibling workflows: `hunt-google-api-attack-surface`, `hunt-google-protojson-error-oracle`
- HTTPQL presets: `gdisc-detect-fetches`, `gdisc-detect-clients6`, `gdisc-detect-sandbox`, `gdisc-surface-aiza`, `gproto-surface-rpc`
- Workflow pre-filter preset: `wf-google-discovery-surface`
