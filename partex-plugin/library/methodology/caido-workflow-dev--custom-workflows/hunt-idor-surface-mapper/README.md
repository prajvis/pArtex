# IDOR Surface Mapper

**ID:** `hunt-idor-surface-mapper`
**Category:** Access Control
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Maps Insecure Direct Object Reference (IDOR) attack surface by detecting resource identifiers in API paths, query parameters, and JSON response bodies. Normalizes paths by replacing dynamic IDs with placeholders (`:id`, `:uuid`, `:oid`) for pattern-based deduplication, ensuring one finding per unique endpoint pattern rather than per request. See `skills/insecure-direct-object-references/`.

## Detection criteria

- **Numeric sequential IDs** in path segments (e.g., `/api/users/12345`) — normalized to `:id`
- **UUIDs** in path segments — normalized to `:uuid`
- **MongoDB ObjectIds** (24 hex chars) in path segments — normalized to `:oid`
- **ID query parameters**: `id`, `user_id`, `userId`, `account_id`, `order_id`, `org_id`, `team_id`, `resource_id`, `file_id`, and variants
- **JSON response ID fields**: 2+ identifier fields (`id`, `user_id`, `owner_id`, etc.) suggest an enumerable collection
- **GraphQL node IDs**: base64-encoded `gid://` patterns in response bodies
- Higher confidence for numeric sequential IDs combined with mutating methods (`PUT`, `PATCH`, `DELETE`)
- Skips static assets (`.css`, `.js`, `.png`, etc.) and 5xx responses

## Signal output

- **Title:** `DETECT: Numeric ID in Path` / `DETECT: UUID Resource Identifier in Path` / `DETECT: MongoDB ObjectId in Path` / `DETECT: ID Query Parameters (...)` / `DETECT: Enumerable Collection (...)` / `DETECT: GraphQL Global Node IDs`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-idor-surface:<host>:<normalizedPath>:<slug>` — deduplicates by normalized path pattern, not actual ID value

## False positive rate

**Low-Medium** — Numeric IDs in API paths are a reliable indicator of IDOR surface. UUID and ObjectId detections are lower confidence since UUIDs are harder to enumerate. Query parameter detection may flag read-only public endpoints. JSON collection detection confirms the presence of enumerable identifiers but does not confirm missing authorization.

## Next steps

Replay detected requests with a different user's session to verify authorization enforcement. For mutating methods (`PUT`, `PATCH`, `DELETE`), attempt to modify another user's resource. Decode GraphQL node IDs to extract resource types and numeric components. Use disclosed IDs from collection responses to test access on individual resource endpoints.

## Community workflow overlap

**gap-sus-params** — The community workflow flags suspicious query parameters generically. This workflow specifically targets resource identifier patterns (numeric IDs, UUIDs, ObjectIds) in both paths and parameters, normalizes paths for IDOR-specific deduplication, and analyzes JSON response bodies for enumerable collections and GraphQL node IDs.
