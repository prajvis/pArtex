# RFC 7643 — SCIM Core Schema (Security-Focused Extract)

> Full specification: RFC 7643 (https://www.rfc-editor.org/rfc/rfc7643)
> Sections included: 1 (Introduction), 2 (Schema), 3 (Common Attributes), 4 (Core Resources), 5 (Service Provider Config), 7 (Attribute Characteristics), 9 (Security Considerations)
> Sections omitted: 8 (JSON examples), 10 (IANA), 11 (References)

## 1. Introduction

SCIM: platform-neutral schema + extension model for users/groups in JSON. Core schema URI: `urn:ietf:params:scim:schemas:core:2.0:User`

## 2. SCIM Schema

### 2.1. Attributes

Names case-insensitive, camel-cased. Resources MUST specify schema via `schemas`. Names: `ATTRNAME = ALPHA *(nameChar)` where `nameChar = "$" / "-" / "_" / DIGIT / ALPHA`.

### 2.2. Attribute Characteristics

Defaults if not stated: required=false, caseExact=false, mutability=readWrite, returned=default, uniqueness=none, type=string.

### 2.3. Data Types

| SCIM Data Type | "type" | JSON Type |
|---|---|---|
| String | "string" | String |
| Boolean | "boolean" | true/false |
| Decimal | "decimal" | Number |
| Integer | "integer" | Number (no fractional) |
| DateTime | "dateTime" | String (xsd:dateTime) |
| Binary | "binary" | String (base64) |
| Reference | "reference" | String (URI) |
| Complex | "complex" | Object |

Reference URI MUST be HTTP-addressable. Complex attributes MUST NOT nest sub-attributes (max one level).

### 2.4. Multi-Valued Attributes

Default sub-attributes: type, primary (Boolean, at most once `true`), display (mutability=immutable), value, $ref.

### 2.5. Unassigned and Null Values

Unassigned, null, or empty array are equivalent. Assigning null or empty array = unassigned.

## 3. Common Attributes

**id**: Unique, stable, non-reassignable. caseExact=true, mutability=readOnly, returned=always. Client MUST NOT specify. "bulkId" reserved.

**externalId**: Provisioning-client-defined. Scoped to provisioning domain. caseExact=true, mutability=readWrite. OPTIONAL.

**meta**: readOnly metadata. Sub-attributes: resourceType, created, lastModified, location (MUST match Content-Location), version (ETag; if not strong validator, prefix "W/").

**schemas**: REQUIRED URI array. At least one. No duplicates. Order MUST NOT impact behavior.

## 4. SCIM Core Resources

### 4.1. User

- **userName**: REQUIRED, case-insensitive, globally unique. Used for direct authentication.
- **active**: Boolean; false = suspended.
- **password**: mutability=writeOnly, returned=never. SHALL NOT be returned. SHOULD hash if stored locally. MUST transit over TLS.
- **emails**: SHOULD conform to RFC 5321. Types: "work", "home", "other"
- **groups**: mutability=readOnly. Types: "direct", "indirect"

### 4.2. Group

Schema: `urn:ietf:params:scim:schemas:core:2.0:Group`. **displayName**: REQUIRED. **members**: sub-attributes immutable.

### 4.3. Enterprise User Extension

Schema: `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User`. Attributes: employeeNumber, costCenter, organization, division, department, manager.

## 5. Service Provider Configuration

Schema: `urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig`. All mutability=readOnly. Includes: patch, bulk, filter, changePassword, sort, etag (Boolean); bulk.maxOperations, bulk.maxPayloadSize, filter.maxResults (Integer); authenticationSchemes (oauth, oauth2, oauthbearertoken, httpbasic, httpdigest).

## 7. Attribute Characteristics

### mutability
- **readOnly**: SHALL NOT be modified
- **readWrite**: MAY be updated/read (DEFAULT)
- **immutable**: MAY be set at creation; SHALL NOT be updated afterward
- **writeOnly**: MAY be updated; SHALL NOT be returned

### returned
- **always**: Always returned (e.g., "id")
- **never**: Never returned (e.g., passwords)
- **default**: Returned by default (DEFAULT)
- **request**: Returned only if modified or explicitly requested

### uniqueness
- **none**: No uniqueness enforced (DEFAULT)
- **server**: SHOULD be unique within SCIM endpoint/tenancy
- **global**: SHOULD be globally unique

## 9. Security Considerations

### 9.2. Passwords

Cleartext or hashed password SHALL NOT be returned. If held locally, SHOULD hash. Cleartext processing: prepare for international comparison → validate policy → encrypt. Passing cleartext to another system MUST use TLS. Temporary persistence MUST use encryption.

### 9.3. Privacy

SCIM resources contain PII. Providers and clients SHOULD: minimize returned data, consider multi-hop propagation risk, use opaque identifiers, limit exposure via "returned" characteristic, apply access control per client capabilities.
