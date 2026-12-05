# GraphQL Batching Abuse

**ID:** `hunt-graphql-batching-abuse`
**Category:** Injection
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies GraphQL endpoints that accept batched array payloads (`[{query:...},{query:...}]`), which can be abused for rate-limit bypass and brute-force amplification. A single HTTP request containing multiple GraphQL operations may bypass per-request rate limiting, enabling credential stuffing and enumeration attacks. See `skills/graphql-injection/`.

## Detection criteria

- Request body starts with `[` and contains multiple `"query"` keys (array of GraphQL operations)
- Response body starts with `[{` confirming server processes batched queries
- Presence or absence of `X-RateLimit-*` headers to assess rate-limit enforcement

## Signal output

- **Title:** `DETECT: GraphQL Batching Accepted` / `DETECT: GraphQL Batching Attempted`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-graphql-batching:<host>:<path>`

## False positive rate

**Low** -- Only triggers when the request body is a JSON array containing multiple GraphQL query objects. High confidence when the response is also an array.

## Next steps

Send a batched array of login mutations to test brute-force amplification. Verify whether rate limiting applies per-query or per-request. Test with increasing batch sizes to find limits.

## Community workflow overlap

None.
