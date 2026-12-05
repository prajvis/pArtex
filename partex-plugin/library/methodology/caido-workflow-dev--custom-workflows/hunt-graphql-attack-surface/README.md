# GraphQL Attack Surface

**ID:** `hunt-graphql-attack-surface`
**Category:** Cloud & Infrastructure
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Maps GraphQL attack surface beyond basic introspection: confirmed GraphQL endpoints via `__typename`, field suggestion error messages that leak schema information, deprecated field exposure, batch query support (array POST bodies), debug interfaces (GraphiQL, Playground, Voyager, Altair), subscription endpoints, and query depth/complexity limit errors. See `skills/denial-of-service/`.

## Detection criteria

- Response JSON containing `__typename` (confirms GraphQL)
- "Did you mean" / "Cannot query field" error messages (schema leak via field suggestions)
- `@deprecated` or `isDeprecated` in responses (deprecated fields with potential auth gaps)
- Array POST body `[{"query":...}]` to GraphQL paths (batch query support)
- HTML containing GraphiQL, Playground, Voyager, Altair, Explorer markup
- `subscriptionType` or `Subscription` in responses
- "query depth" / "complexity limit" error messages

## Signal output

- **Title:** `DETECT: GraphQL Endpoint Confirmed` / `DETECT: GraphQL Batch Query Support` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-graphql-attack:<host>:<path>:<slug>`

## False positive rate

**Low** — `__typename` is definitive for GraphQL. Field suggestions and debug interfaces are always real. Batch query detection depends on request body format.

## Next steps

Run introspection query. Use clairvoyance for schema reconstruction via field suggestions. Test batch queries for rate limit bypass and brute-force. Attempt deeply nested queries for DoS. Check deprecated fields for authorization bypass.

## Community workflow overlap

**introspection-query** — The community workflow detects introspection query responses. This workflow covers the broader GraphQL attack surface: endpoint confirmation, schema leak via suggestions, batch queries, debug interfaces, and subscriptions.
