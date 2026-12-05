# RFC 7644 — SCIM Protocol (Security-Focused Extract)

> Full specification: RFC 7644 (https://www.rfc-editor.org/rfc/rfc7644)
> Sections included: 2 (Authentication), 3.2 (Endpoints), 3.3 (Creating), 3.4 (Retrieving), 3.5 (Modifying), 3.6 (Deleting), 3.7 (Bulk), 3.12 (Error Handling), 5 (Internationalized Strings), 6 (Multi-Tenancy), 7 (Security)
> Sections omitted: 1 (Introduction), 3.1, 3.8–3.11, 3.13–3.14, 4 (examples), 8 (IANA), 9 (References)

## 2. Authentication and Authorization

No own auth scheme. Depends on TLS + standard HTTP auth: TLS Client Authentication, Bearer Tokens (RFC 6750) + TLS + OAuth 2.0, Cookies, Basic Auth (avoid; combine with other factors). Service provider SHALL indicate supported auth via `WWW-Authenticate`. MUST map authenticated client to access control policy.

Anonymous requests MAY be acceptable in some deployments (e.g., self-registration). See Section 7.6.

## 3.2. Endpoints and HTTP Methods

| HTTP Method | SCIM Usage |
|---|---|
| GET | Retrieve complete or partial resources |
| POST | Create, search, or bulk-modify |
| PUT | Replace attributes (MUST NOT create new) |
| PATCH | Partial update |
| DELETE | Delete resource |

| Resource | Endpoint | Operations |
|---|---|---|
| User | /Users | GET, POST, PUT, PATCH, DELETE |
| Group | /Groups | GET, POST, PUT, PATCH, DELETE |
| Self | /Me | GET, POST, PUT, PATCH, DELETE |
| Service provider config | /ServiceProviderConfig | GET |
| Resource type | /ResourceTypes | GET |
| Schema | /Schemas | GET |
| Bulk | /Bulk | POST |
| Search | [prefix]/.search | POST |

## 3.3. Creating (POST)

- **readOnly** in body SHALL be ignored
- **readWrite** omitted MAY get defaults
- Client MAY send null or [] to clear values

Success: HTTP 201. URI MUST be in `Location` header and `meta.location`. Duplicate userName → HTTP 409, scimType "uniqueness".

## 3.4. Retrieving

### 3.4.2.2. Filtering

OPTIONAL. Operators: eq, ne, co, sw, ew, pr, gt, ge, lt, le. Logical: and, or, not (precedence: not > and > or). Boolean/Binary with gt/ge/lt/le → HTTP 400 "invalidFilter". Unrecognized operation → HTTP 400.

### 3.4.2.4. Pagination

- **startIndex**: 1-based (default: 1; < 1 → treated as 1)
- **count**: max results per page (negative → 0; 0 = return only totalResults)

Not stateful. Providers MUST NOT return more than count.

### 3.4.3. Querying with POST

POST to `/.search`. Schema: `urn:ietf:params:scim:api:messages:2.0:SearchRequest`. Supports filter, sortBy, sortOrder, startIndex, count, attributes, excludedAttributes.

## 3.5. Modifying

### 3.5.1. PUT

Replaces all attributes. MUST NOT create new resources. readOnly = ignored; immutable if already set must match or HTTP 400 "mutability"; required MUST be specified.

### 3.5.2. PATCH

Body MUST contain schema `urn:ietf:params:scim:api:messages:2.0:PatchOp` and "Operations" array. ops: "add", "remove", "replace". "path" OPTIONAL for add/replace, REQUIRED for remove. Atomic — any failure → original resource restored. Remove without "path" → HTTP 400 "noTarget".

## 3.7. Bulk Operations

POST to `/Bulk`. Schema: `urn:ietf:params:scim:api:messages:2.0:BulkRequest`. Sequential. "bulkId" enables cross-referencing. Servers MAY limit maxOperations and maxPayloadSize.

## 3.12. Error Handling

Schema: `urn:ietf:params:scim:api:messages:2.0:Error` with: schemas, detail, status, scimType. Key scimType values: invalidFilter, tooMany, uniqueness, mutability, invalidSyntax, invalidPath, noTarget, invalidValue, invalidVers, sensitive.

## 5. Internationalized Strings

Before comparing or testing uniqueness of "userName" or "password", MUST use PRECIS preparation (RFC 7613/RFC 7564).

## 6. Multi-Tenancy

OPTIONAL. Tenancy via URL prefix, sub-domain, or HTTP header. SCIM ids need not be globally unique across tenants; externalId unique only within tenant.

## 7. Security Considerations

### 7.2. TLS

Clients and providers MUST require TLS. Provider MUST support TLS 1.2+. Client MUST verify server identity per RFC 6125.

### 7.4. Bearer Token and Cookie

- MUST contain sufficient entropy; MUST be exchanged over TLS
- Bearer tokens MUST have limited lifetime
- HTTP cookies SHOULD last no longer than browser session

### 7.5. Privacy

SCIM contains PII. Clients using GET with sensitive filters SHOULD use POST instead (§3.4.3). Servers SHOULD respond HTTP 403 to GET with sensitive filters, scimType "sensitive".

### 7.6. Anonymous Requests

If permitted: authenticate web UI component, rate-limit per client, default new Users with active=false.

### 7.7. Secure Storage

Provide injection attack countermeasures. No cleartext credentials. Store credentials encrypted (hashed). Secure password policies, account lockouts, tar pit. Define access control models differentiating client apps vs user self-service.
