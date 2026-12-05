# RFC 7519 — JSON Web Token (JWT) (Security-Focused Extract)

> Full specification: RFC 7519 (https://www.rfc-editor.org/rfc/rfc7519)
> Sections included: Abstract, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12
> Sections omitted: 1 (Introduction, except Abstract), Appendices A-C, 13 (References), Acknowledgements, Authors' Addresses

## Abstract

JSON Web Token (JWT) is compact, URL-safe means of representing claims to be transferred between two parties. Claims in JWT are encoded as JSON object that is used as payload of JSON Web Signature (JWS) structure or as plaintext of JSON Web Encryption (JWE) structure, enabling claims to be digitally signed or integrity protected with Message Authentication Code (MAC) and/or encrypted.

## 2. Terminology

Terms from JWS: "JSON Web Signature (JWS)", "Base64url Encoding", "Header Parameter", "JOSE Header", "JWS Compact Serialization", "JWS Payload", "JWS Signature", and "Unsecured JWS".

Terms from JWE: "JSON Web Encryption (JWE)", "Content Encryption Key (CEK)", "JWE Compact Serialization", "JWE Encrypted Key", and "JWE Initialization Vector".

Terms from RFC 4949: "Ciphertext", "Digital Signature", "Message Authentication Code (MAC)", and "Plaintext".

**JSON Web Token (JWT):** string representing set of claims as JSON object that is encoded in JWS or JWE, enabling claims to be digitally signed or MACed and/or encrypted.

**JWT Claims Set:** JSON object that contains claims conveyed by JWT.

**Claim:** piece of information asserted about subject. Represented as name/value pair consisting of Claim Name and Claim Value.

**Claim Name:** name portion of claim representation. Always string.

**Claim Value:** value portion of claim representation. Can be any JSON value.

**Nested JWT:** JWT in which nested signing and/or encryption are employed. JWT is used as payload or plaintext value of enclosing JWS or JWE structure.

**Unsecured JWT:** JWT whose claims are not integrity protected or encrypted.

**Collision-Resistant Name:** name in namespace that enables names to be allocated in manner so they are highly unlikely to collide with other names. Examples: Domain Names, OIDs, UUIDs.

**StringOrURI:** JSON string value, with additional requirement that any value containing ":" character MUST be URI. Compared as case-sensitive strings with no transformations or canonicalizations.

**NumericDate:** JSON numeric value representing number of seconds from 1970-01-01T00:00:00Z UTC until specified UTC date/time, ignoring leap seconds. Equivalent to POSIX "Seconds Since Epoch". Non-integer values can be represented.

## 3. JSON Web Token (JWT) Overview

JWTs represent set of claims as JSON object that is encoded in JWS and/or JWE structure. This JSON object is JWT Claims Set. Member names within JWT Claims Set are referred to as Claim Names. Corresponding values are referred to as Claim Values.

Contents of JOSE Header describe cryptographic operations applied to JWT Claims Set:

- If JOSE Header is for JWS, JWT is represented as JWS and claims are digitally signed or MACed, with JWT Claims Set being JWS Payload.
- If JOSE Header is for JWE, JWT is represented as JWE and claims are encrypted, with JWT Claims Set being plaintext encrypted by JWE.
- JWT may be enclosed in another JWE or JWS structure to create Nested JWT, enabling nested signing and encryption.

JWT is represented as sequence of URL-safe parts separated by period ('.') characters. Each part contains base64url-encoded value. Number of parts depends on serialization (JWS Compact = 3 parts, JWE Compact = 5 parts).

### 3.1. Example JWT

JOSE Header:

 {"typ":"JWT",
 "alg":"HS256"}

JWT Claims Set:

 {"iss":"joe",
 "exp":1300819380,
 "http://example.com/is_root":true}

Complete JWT (JWS Compact Serialization):

 EyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9
.
 EyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt
 CGxlLmNvbS9pc19yb290Ijp0cnVlfQ
.
 DBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk

## 4. JWT Claims

JWT Claims Set represents JSON object whose members are claims conveyed by JWT. Claim Names within JWT Claims Set MUST be unique; JWT parsers MUST either reject JWTs with duplicate Claim Names or use JSON parser that returns only lexically last duplicate member name.

Set of claims that JWT must contain to be considered valid is context dependent and is outside scope of this specification. All claims that are not understood by implementations MUST be ignored.

There are three classes of JWT Claim Names: Registered, Public, and Private.

### 4.1. Registered Claim Names

None of claims below are mandatory; they provide starting point for useful, interoperable claims. Applications should define which specific claims they use and when they are required or optional.

#### 4.1.1. "iss" (Issuer) Claim

Identifies principal that issued JWT. Processing is generally application specific. "iss" value is case-sensitive string containing StringOrURI value. Use is OPTIONAL.

#### 4.1.2. "sub" (Subject) Claim

Identifies principal that is subject of JWT. Claims in JWT are normally statements about subject. Subject value MUST either be scoped to be locally unique in context of issuer or be globally unique. "sub" value is case-sensitive string containing StringOrURI value. Use is OPTIONAL.

#### 4.1.3. "aud" (Audience) Claim

Identifies recipients that JWT is intended for. Each principal intended to process JWT MUST identify itself with value in audience claim. If principal processing claim does not identify itself with value in "aud" claim when this claim is present, then **JWT MUST be rejected**. In general case, "aud" value is array of case-sensitive strings, each containing StringOrURI value. In special case when JWT has one audience, "aud" value MAY be single case-sensitive string containing StringOrURI value. Interpretation of audience values is generally application specific. Use is OPTIONAL.

#### 4.1.4. "exp" (Expiration Time) Claim

Identifies expiration time on or after which JWT MUST NOT be accepted for processing. Current date/time MUST be before expiration date/time. Implementers MAY provide for some small leeway (usually no more than few minutes) to account for clock skew. Its value MUST be number containing NumericDate value. Use is OPTIONAL.

#### 4.1.5. "nbf" (Not Before) Claim

Identifies time before which JWT MUST NOT be accepted for processing. Current date/time MUST be after or equal to not-before date/time. Implementers MAY provide for some small leeway to account for clock skew. Its value MUST be number containing NumericDate value. Use is OPTIONAL.

#### 4.1.6. "iat" (Issued At) Claim

Identifies time at which JWT was issued. Can determine age of JWT. Its value MUST be number containing NumericDate value. Use is OPTIONAL.

#### 4.1.7. "jti" (JWT ID) Claim

Provides unique identifier for JWT. Identifier value MUST be assigned how ensures negligible probability of accidental duplication; if multiple issuers, collisions MUST be prevented among values produced by different issuers. "jti" claim can **prevent JWT from being replayed**. "jti" value is case-sensitive string. Use is OPTIONAL.

### 4.2. Public Claim Names

Claim Names can be defined at will. To prevent collisions, new Claim Names should either be registered in IANA "JSON Web Token Claims" registry or be Public Name (containing Collision-Resistant Name).

### 4.3. Private Claim Names

Producer and consumer MAY agree to use Private Names. Unlike Public Claim Names, Private Claim Names are subject to collision and should be used with caution.

## 5. JOSE Header

For JWT, JOSE Header describes cryptographic operations applied to JWT and optionally additional properties.

### 5.1. "typ" (Type) Header Parameter

Used by JWT applications to declare media type of this complete JWT. If present, it is RECOMMENDED that its value be "JWT". While media type names are not case sensitive, it is RECOMMENDED that "JWT" always be spelled using uppercase characters for compatibility with legacy implementations. Use is OPTIONAL.

### 5.2. "cty" (Content Type) Header Parameter

Used to convey structural information about JWT. In normal case (no nested signing or encryption), use of this Header Parameter is NOT RECOMMENDED. For nested signing or encryption, this Header Parameter MUST be present and value MUST be "JWT". It is RECOMMENDED that "JWT" always be spelled using uppercase characters.

### 5.3. Replicating Claims as Header Parameters

In some applications using encrypted JWTs, it is useful to have unencrypted representation of some claims. This specification allows claims present in JWT Claims Set to be replicated as Header Parameters in JWT that is JWE.

If replicated claims are present, receiving application SHOULD verify that their values are identical, unless application defines other processing rules. It is responsibility of application to ensure that only claims safe to transmit unencrypted are replicated.

Registered Header Parameter names for this purpose: "iss" (issuer), "sub" (subject), and "aud" (audience).

## 6. Unsecured JWTs

To support use cases where JWT content is secured by means other than signature/encryption contained within JWT, JWTs MAY be created without signature or encryption. Unsecured JWT is JWS using "alg" Header Parameter value "none" and with empty string for its JWS Signature value.

Example JOSE Header:

 {"alg":"none"}

Example Unsecured JWT:

 EyJhbGciOiJub25lIn0
.
 EyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt
 CGxlLmNvbS9pc19yb290Ijp0cnVlfQ
.

(Note trailing period with empty JWS Signature.)

## 7. Creating and Validating JWTs

### 7.1. Creating JWT

1. Create JWT Claims Set containing desired claims. Whitespace is explicitly allowed; no canonicalization need be performed.
2. Let Message be octets of UTF-8 representation of JWT Claims Set.
3. Create JOSE Header containing desired Header Parameters. JWT MUST conform to either JWS or JWE specification.
4. Depending upon whether JWT is JWS or JWE:
 - If JWS: create JWS using Message as JWS Payload; all steps in JWS for creating JWS MUST be followed.
 - If JWE: create JWE using Message as plaintext; all steps in JWE for creating JWE MUST be followed.
5. If nested signing or encryption operation will be performed, let Message be JWS or JWE, and return to Step 3, using "cty" value of "JWT" in new JOSE Header.
6. Otherwise, let resulting JWT be JWS or JWE.

### 7.2. Validating JWT

If any of listed steps fail, then JWT MUST be rejected.

1. Verify that JWT contains at least one period ('.') character.
2. Let Encoded JOSE Header be portion of JWT before first period ('.') character.
3. Base64url decode Encoded JOSE Header (no line breaks, whitespace, or other additional characters).
4. Verify that resulting octet sequence is UTF-8-encoded valid JSON object conforming to RFC 7159; let JOSE Header be this JSON object.
5. Verify that JOSE Header includes only parameters and values whose syntax and semantics are both understood and supported or that are specified as being ignored when not understood.
6. Determine whether JWT is JWS or JWE using any of methods described in Section 9 of JWE.
7. Depending upon whether JWT is JWS or JWE:
 - If JWS: follow steps in JWS for validating JWS. Let Message be result of base64url decoding JWS Payload.
 - If JWE: follow steps in JWE for validating JWE. Let Message be resulting plaintext.
8. If JOSE Header contains "cty" value of "JWT", Message is JWT that was subject of nested signing or encryption. Return to Step 1, using Message as JWT.
9. Otherwise, base64url decode Message.
10. Verify that resulting octet sequence is UTF-8-encoded valid JSON object; let JWT Claims Set be this JSON object.

**Important:** It is application decision which algorithms may be used in given context. Even if JWT can be successfully validated, unless algorithms used are acceptable to application, it SHOULD reject JWT.

### 7.3. String Comparison Rules

Comparison rules from JWS Section 5.3 MUST be used for all JSON string comparisons, except where definition of member explicitly calls for different rules. Only "typ" and "cty" member values do not use these comparison rules.

Some applications may include case-insensitive information in case-sensitive value (e.g., DNS name in "iss"). In those cases, application may need to define convention for canonical case representation.

## 8. Implementation Requirements

**Mandatory to implement:**

- HMAC SHA-256 ("HS256") and "none"

**Recommended:**

- RSASSA-PKCS1-v1_5 with SHA-256 ("RS256")
- ECDSA using P-256 and SHA-256 ("ES256")

**If encryption is supported (OPTIONAL), mandatory to implement:**

- RSAES-PKCS1-v1_5 with 2048-bit keys ("RSA1_5")
- AES Key Wrap with 128- and 256-bit keys ("A128KW" and "A256KW")
- AES-CBC and HMAC SHA-2 ("A128CBC-HS256" and "A256CBC-HS512")

**Recommended for encryption:**

- ECDH-ES to wrap CEK ("ECDH-ES+A128KW" and "ECDH-ES+A256KW")
- AES GCM with 128- and 256-bit keys ("A128GCM" and "A256GCM")

Support for Nested JWTs is OPTIONAL.

## 9. URI for Declaring that Content is JWT

This specification registers URN `urn:ietf:params:oauth:token-type:jwt` for use by applications that declare content types using URIs to indicate that content is JWT.

## 10. IANA Considerations

### 10.1. JSON Web Token Claims Registry

| Claim Name | Description | Specification |
|---|---|---|
| `iss` | Issuer | Section 4.1.1 |
| `sub` | Subject | Section 4.1.2 |
| `aud` | Audience | Section 4.1.3 |
| `exp` | Expiration Time | Section 4.1.4 |
| `nbf` | Not Before | Section 4.1.5 |
| `iat` | Issued At | Section 4.1.6 |
| `jti` | JWT ID | Section 4.1.7 |

### 10.2. OAuth URI Sub-Namespace

- URN: `urn:ietf:params:oauth:token-type:jwt`
- Common Name: JSON Web Token (JWT) Token Type

### 10.3. Media Type

- `application/jwt` -- indicates content is JWT

### 10.4. Header Parameter Names (for claim replication in JWE)

| Header Parameter Name | Description | Usage Location |
|---|---|---|
| `iss` | Issuer | JWE |
| `sub` | Subject | JWE |
| `aud` | Audience | JWE |

## 11. Security Considerations

All security considerations in JWS specification apply to JWT. All JWE security considerations apply when encryption is employed. In particular, Sections 10.12 ("JSON Security Considerations") and 10.13 ("Unicode Comparison Security Considerations") of JWS apply equally to JWT Claims Set.

### 11.1. Trust Decisions

Contents of JWT cannot be relied upon in trust decision unless its contents have been cryptographically secured and bound to context necessary for trust decision. In particular, key(s) used to sign and/or encrypt JWT will typically need to **verifiably be under control of party identified as issuer** of JWT.

### 11.2. Signing and Encryption Order

While syntactically signing and encryption operations for Nested JWTs may be applied in any order, if both signing and encryption are necessary, **normally producers should sign message and then encrypt result** (thus encrypting signature). This prevents:

- Attacks in which signature is stripped, leaving encrypted message.
- Provides privacy for signer.
- Signatures over encrypted text are not considered valid in many jurisdictions.

Note: Because JWE only supports authenticated encryption algorithms, cryptographic concerns about potential need to sign after encryption that apply in many contexts do not apply to this specification.

## 12. Privacy Considerations

JWT may contain privacy-sensitive information. Measures MUST be taken to prevent disclosure to unintended parties:

- Use encrypted JWT and authenticate recipient.
- Ensure JWTs containing unencrypted privacy-sensitive information are only transmitted using protocols utilizing encryption that support endpoint authentication (e.g., TLS).
- Omit privacy-sensitive information from JWT (simplest approach).
