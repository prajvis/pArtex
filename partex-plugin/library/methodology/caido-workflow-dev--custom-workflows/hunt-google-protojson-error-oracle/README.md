# Google ProtoJSON Error Oracle Leak

**ID:** `hunt-google-protojson-error-oracle`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Captures Google API responses where the ProtoJSON parser has leaked top-level field schema information via the canonical error oracle pattern:

```
Invalid value at 'browse_id' (TYPE_STRING), 2
Invalid value at 'continuation' (TYPE_STRING), 7
Invalid value at 'has_external_ad_vars' (TYPE_BOOL), 12
Invalid value at 'player_request' (type.googleapis.com/youtube.api.pfiinnertube.PlayerRequest), 10
```

These responses come "for free" — any time the JS frontend (or a deliberate probe) sends a malformed body to a ProtoJSON endpoint (`Content-Type: application/json+protobuf`), the server returns one error line per top-level field, leaking the field name, type, and proto field number. This is the foundation of the YouTube creator-emails bug ($20k) and many other Google PII findings.

The workflow extracts every `<field, index, type>` triple, captures any `type.googleapis.com/<package>.<Message>` nested-message references (which can be cross-referenced against the [`googleapis/googleapis` GitHub org](https://github.com/googleapis/googleapis) for full proto definitions), and identifies any leaked `oneof` group names.

## Detection criteria

- Response body matches `/Invalid value at\s+['"][^'"\n]+['"]\s*\([^)]+\)(?:\s*,\s*\d+)?/`
- At least one field leaked
- Host is a Google-owned domain (`*.googleapis.com`, `*.google.com`, `*.youtube.com`, `*.gmail.com`, `*.android.com`, `*.chromium.org`, `*.withgoogle.com`, `*.googleusercontent.com`, `*.clients6.google.com`, `*.googleadservices.com`, `*.doubleclick.net`)
- Response body ≤ 500KB and not binary (image/font/audio/video/octet-stream/zip/pdf)

The host check keeps noise low — non-Google APIs that happen to use a similar error format (rare) won't fire.

## Signal output

- **Title:** `DETECT: Google ProtoJSON Schema Leak (<N> fields)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-google-protojson-error-oracle:<host>:<path>`
- **Description includes:**
  - Compact field list (up to 30) — `#index name: TYPE`
  - Nested message types referenced (up to 10)
  - `oneof` group names if leaked
  - Recommended next steps (full schema probe with `[1,2,...,30]`, look for hidden booleans, run `req2proto`)

## False positive rate

**Low** — the error pattern is specific enough that non-protobuf parsers don't emit it. The Google-host scope filter eliminates the rare third-party code that mimics the format.

## Next steps

1. **Run the full schema probe** against the same endpoint with `[1,1,...,30]` and then `[true,true,...,30]` ProtoJSON bodies — the boolean variant catches numeric and string fields the integer variant misses.
2. **Walk into nested message types** by sending probe arrays at the leaked nested-message indices.
3. **Identify hidden booleans** in the recovered schema — `includeSuspended`, `includeRedacted`, `includeDeleted`, `internalView`, etc. These often flip privacy redaction. See `skills/google-protobuf/references/hidden-boolean-parameters.md`.
4. **Cross-reference public proto packages** in [`googleapis/googleapis`](https://github.com/googleapis/googleapis) for nested-message types in the leaked schema.
5. **Automate** with [`req2proto`](https://github.com/ddd/req2proto) — see `skills/google-protobuf/references/req2proto-automation.md`.

## Community workflow overlap

**none** — no existing community or OpenHunt workflow detects ProtoJSON-specific schema leakage. Generic error-leak workflows (`hunt-error-debug-leak`, `hunt-stack-trace-detector`) do not parse this format.

## Related

- Skill: `skills/google-protobuf/`
- Sibling skills: `skills/google-discovery-documents/`, `skills/google-api-authentication/`
- HTTPQL preset: `gproto-detect-error-oracle`
- Workflow pre-filter preset: `wf-google-protojson-error-oracle`
