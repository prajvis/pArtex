# GraphQL Introspection Detector

**ID:** `hunt-graphql-introspection-detector`
**Category:** Injection
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Passively maps GraphQL attack surface across five detection layers. Identifies GraphQL endpoints from request analysis (known path patterns `/graphql`, `/gql`, `/api/graphql`, `/query`, `/__graphql`; POST bodies with `"query"` field; GET requests with `?query=` containing GraphQL syntax). Detects GraphQL responses via `__typename`, `__schema`, `queryType`, and the GraphQL error envelope format (`errors[].message` plus `locations`/`path`/`extensions`). Flags field suggestion oracles (`Did you mean`) that allow schema reconstruction without introspection. Detects GraphQL IDEs and playgrounds (GraphiQL, GraphQL Playground, Altair, Voyager) exposed in production. Identifies batch query patterns and alias abuse. Confirms GraphQL endpoints that have explicitly disabled introspection — still worth mapping. References `skills/graphql-injection/`.

## Detection criteria

**A — Request-side endpoint detection:**
- Path matches: `/graphql`, `/gql`, `/api/graphql`, `/v1/graphql`, `/graphql/v1`, `/query`, `/__graphql`
- POST with `Content-Type: application/json` and body containing `"query":` field
- GET with `?query=` parameter containing `{`, `__typename`, `mutation`, or `subscription`

**B — Response-side GraphQL detection:**
- `"__typename"` in JSON response — definitive GraphQL type resolution indicator
- `"__schema"` in JSON response — full introspection data exposed
- `"queryType"` in JSON response — partial schema introspection
- GraphQL error envelope: `"errors"` + `"message"` + any of `"locations"`, `"path"`, `"extensions"`
- `Did you mean <field>` in error — field suggestion oracle active (schema enumerable without introspection)
- `Cannot query field '<x>' on type '<y>'` — type system errors leak schema information

**C — GraphQL IDE / Playground detection:**
- HTML body containing: `<title>GraphiQL</title>`, `id="graphiql"`, `graphql-playground`, `altair`, `graphql-voyager`

**D — Batch query and alias patterns:**
- POST body is a JSON array (`[{...}]`) with `"query"` fields — batch query support
- Single query body with 3+ GraphQL aliases — alias abuse surface

**E — Introspection blocked (endpoint still confirmed):**
- Error messages: `introspection is not allowed`, `introspection has been disabled`, `Introspection not supported`

## Signal output

- **Title:** `DETECT: GraphQL Endpoint Identified`, `DETECT: GraphQL __typename in Response`, `DETECT: GraphQL Introspection Response (__schema exposed)`, `DETECT: GraphQL Schema Metadata in Response (queryType)`, `DETECT: GraphQL Field Suggestion Oracle Active`, `DETECT: GraphQL Error Format in Response`, `DETECT: GraphQL IDE / Playground Accessible (<name>)`, `DETECT: GraphQL Batch Query Detected`, `DETECT: GraphQL Alias Abuse Pattern`, `DETECT: GraphQL Endpoint with Introspection Disabled`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-graphql-introspection:<host>:<path>:<signal-slug>`

## False positive rate

**Low** for `__schema` and `__typename` — these are unambiguous GraphQL indicators. **Low** for field suggestion oracle — the `Did you mean` pattern in a JSON error context is distinctive. **Low** for IDE/playground detection — highly specific HTML patterns. **Medium** for endpoint identification via path — `/query` is a common endpoint name that may not always be GraphQL. **Medium** for GraphQL error format — `errors` + `message` combinations appear in some non-GraphQL JSON APIs. **Low** for batch query detection — JSON array POST bodies with multiple `"query"` fields are definitively GraphQL.

## Next steps

- For `__schema` exposed: extract full schema with `graphql-voyager` or `graphdoc`, map all mutations and sensitive queries
- For field suggestion oracle: run `clairvoyance` for automated wordlist-based schema reconstruction
- For IDE/playground: enumerate full schema interactively, test all mutations for missing authorization
- For batch queries: send array of 100+ identical auth mutations to test for rate limit bypass
- For introspection disabled: try bypass via `\n__schema` injection or whitespace in operation name field; enumerate via field suggestions
- For all GraphQL endpoints: test for IDOR via node IDs, mass assignment via input types, injection in string arguments

## Community workflow overlap

The community `introspection-query` workflow is a **CONVERT** workflow that actively generates and sends introspection query payloads. This workflow (`hunt-graphql-introspection-detector`) **passively detects** GraphQL endpoints and introspection responses in observed traffic — complementary, not duplicative.
