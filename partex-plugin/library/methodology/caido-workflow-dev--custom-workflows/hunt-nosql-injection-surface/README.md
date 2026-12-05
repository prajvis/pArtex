# NoSQL Injection Surface

**ID:** `hunt-nosql-injection-surface`
**Category:** Injection
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies NoSQL injection attack surfaces across MongoDB, Elasticsearch, CouchDB, Neo4j, InfluxDB, Redis, and Meteor/DDP stacks. Detects MongoDB operator injection patterns in request URLs and JSON bodies (`$ne`, `$gt`, `$regex`, `$where`, `$exists`, `$in`, `$nin`, `$or`, `$and`), including bracket-notation variants (`[$ne]`, `[$gt]`). Detects Elasticsearch query DSL requests on `/_search` and related paths (`query_string`, `bool`, `must`, `script`). Identifies CouchDB API endpoints (`/_all_docs`, `/_design/`, `/_view/`). Detects Meteor DDP / SockJS protocol indicators. Identifies NoSQL error messages in responses across all major NoSQL databases. Fingerprints MongoDB backends via Express headers combined with Extended JSON patterns (`$oid`, `$numberLong`, `__v` Mongoose version key). References `skills/nosql-injection/`.

## Detection criteria

- **MongoDB operator in URL:** `[$ne]=`, `[$gt]=`, `[$regex]=`, `[$exists]=`, `[$where]=`, `[$or][]=`, `[$and][]=`
- **MongoDB operator in URL value:** `=$where`, `=$gt`, `=$ne`, `=$regex`
- **MongoDB JSON body operators:** `{"$ne":`, `{"$gt":`, `{"$regex":`, `{"$where":`, `{"$exists":`, `{"$in":`, `{"$nin":`, `{"$or":`, `{"$and":`
- **Elasticsearch DSL paths:** `/_search`, `/_msearch`, `/_query` with `query_string`, `bool`, `must`, `match_all`, `script` in body
- **CouchDB paths:** `/_all_docs`, `/_design/`, `/_view/`
- **Meteor DDP:** `/sockjs`, `/ddp` in path, or DDP protocol `"msg":"connected"` in response
- **NoSQL errors in response:** `MongoError`, `MongoServerError`, `MongoParseError`, `CastError`, `BSONTypeError`, `BSONError`, `E11000 duplicate key error`, `SearchParseException`, `QueryShardException`, `parsing_exception`, `Neo.ClientError.Statement.SyntaxError`, `got unexpected token in string expression`, CouchDB `bad_request` errors, Redis `WRONGTYPE`/`ERR wrong number` errors
- **MongoDB stack fingerprint:** `X-Powered-By: Express` + Extended JSON patterns (`$oid`, `__v`, `$numberLong`)
- **MongoDB Extended JSON in response:** `"$oid":`, `"$numberLong":`, `"$date":`

## Signal output

- **Title:** `DETECT: MongoDB Operator in Request (<operator>)`, `DETECT: MongoDB Operator in JSON Body (<operator>)`, `DETECT: Elasticsearch Query DSL (<type>)`, `DETECT: CouchDB Endpoint (<path>)`, `DETECT: Meteor DDP / SockJS WebSocket Surface`, `DETECT: NoSQL Error in Response (<db-error>)`, `DETECT: Express + MongoDB Stack Fingerprint`, `DETECT: MongoDB Extended JSON in Response`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-nosql-injection-surface:<host>:<path>:<signal-slug>`

## False positive rate

**Low for error-based detections** — NoSQL error messages and MongoDB operator patterns in requests are definitive signals. **Medium for fingerprint detections** — Express + MongoDB signals require multiple corroborating indicators. Elasticsearch DSL detections on `/_search` paths are accurate; `query_string`/`script` patterns in generic JSON endpoints may occasionally appear in non-ES contexts.

## Next steps

- For MongoDB operators: confirm injection with `[$ne]=invalid` auth bypass, test `$where` for server-side JS execution (if not blocked)
- For JSON API MongoDB: replace field values with `{"$gt": ""}` or `{"$regex": ".*"}` to bypass filters
- For Elasticsearch: test `query_string` field with Lucene injection: `" OR _exists_:password"`
- Test Elasticsearch `script` fields for Painless script injection (RCE in older versions)
- For CouchDB: enumerate with `/_all_dbs`, test `/_all_docs?include_docs=true`
- For Meteor DDP: intercept WebSocket frames, inject MongoDB operators into DDP method arguments
- For Neo4j: test Cypher injection via string interpolation in query parameters

## Community workflow overlap

None — no community workflows cover NoSQL injection detection.
