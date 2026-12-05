# RFC 7515 — JSON Web Signature (JWS) (Security-Focused Extract)

> Full specification: RFC 7515 (https://www.rfc-editor.org/rfc/rfc7515)
> Sections included: 2, 3, 4, 5, 6, 7, 8, 9 (registry list only), 10
> Sections omitted: 1 (Introduction), Appendix A-F (examples), 11 (References), Acknowledgements, Authors' Addresses

## 2. Terminology

**JSON Web Signature (JWS):** data structure representing digitally signed or MACed message.

**JOSE Header:** JSON object containing parameters describing cryptographic operations and parameters employed. Comprised of set of Header Parameters.

**JWS Payload:** sequence of octets to be secured -- a.k.a. Message. Can contain arbitrary sequence of octets.

**JWS Signature:** Digital signature or MAC over JWS Protected Header and JWS Payload.

**Header Parameter:** name/value pair that is member of JOSE Header.

**JWS Protected Header:** JSON object that contains Header Parameters that are integrity protected by JWS Signature. For JWS Compact Serialization, this comprises entire JOSE Header. For JWS JSON Serialization, this is one component of JOSE Header.

**JWS Unprotected Header:** JSON object that contains Header Parameters that are not integrity protected. Can only be present when using JWS JSON Serialization.

**Base64url Encoding:** Base64 encoding using URL- and filename-safe character set defined in Section 5 of RFC 4648, with all trailing '=' characters omitted and without line breaks, whitespace, or other additional characters.

**JWS Signing Input:** input to digital signature or MAC computation. Its value is `ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' || BASE64URL(JWS Payload))`.

**JWS Compact Serialization:** representation of JWS as compact, URL-safe string.

**JWS JSON Serialization:** representation of JWS as JSON object. Enables multiple digital signatures and/or MACs to be applied to same content. Neither optimized for compactness nor URL-safe.

**Unsecured JWS:** JWS that provides no integrity protection. Uses "alg" value "none".

**StringOrURI:** JSON string value, with additional requirement that any value containing ":" character MUST be URI. Compared as case-sensitive strings with no transformations or canonicalizations applied.

## 3. JWS Overview

JWS represents digitally signed or MACed content using JSON data structures and base64url encoding. JWS represents these logical values:

- JOSE Header
- JWS Payload
- JWS Signature

For JWS, JOSE Header members are union of:

- JWS Protected Header
- JWS Unprotected Header

### 3.1. JWS Compact Serialization Overview

In JWS Compact Serialization, no JWS Unprotected Header is used. JOSE Header and JWS Protected Header are same.

JWS is represented as concatenation:

 BASE64URL(UTF8(JWS Protected Header)) || '.' ||
 BASE64URL(JWS Payload) || '.' ||
 BASE64URL(JWS Signature)

### 3.2. JWS JSON Serialization Overview

In JWS JSON Serialization, one or both of JWS Protected Header and JWS Unprotected Header MUST be present. JWS is represented as JSON object containing some or all of these four members:

- `"protected"`, with value `BASE64URL(UTF8(JWS Protected Header))`
- `"header"`, with value JWS Unprotected Header
- `"payload"`, with value `BASE64URL(JWS Payload)`
- `"signature"`, with value `BASE64URL(JWS Signature)`

JWS JSON Serialization can also represent multiple signature and/or MAC values.

## 4. JOSE Header

Header Parameter names within JOSE Header MUST be unique; JWS parsers MUST either reject JWSs with duplicate Header Parameter names or use JSON parser that returns only lexically last duplicate member name.

There are three classes of Header Parameter names: Registered, Public, and Private.

### 4.1. Registered Header Parameter Names

**"alg" (Algorithm):** Identifies cryptographic algorithm used to secure JWS. This Header Parameter MUST be present and MUST be understood and processed by implementations. "alg" value is case-sensitive ASCII string containing StringOrURI value.

**"jku" (JWK Set URL):** URI that refers to resource for set of JSON-encoded public keys. Keys MUST be encoded as JWK Set. Protocol used to acquire resource MUST provide integrity protection; HTTP GET request MUST use TLS; and identity of server MUST be validated. Use is OPTIONAL.

**"jwk" (JSON Web Key):** public key that corresponds to key used to digitally sign JWS, represented as JSON Web Key. Use is OPTIONAL.

**"kid" (Key ID):** hint indicating which key was used to secure JWS. Allows originators to explicitly signal change of key to recipients. Its value MUST be case-sensitive string. Use is OPTIONAL.

**"x5u" (X.509 URL):** URI that refers to resource for X.509 public key certificate or certificate chain corresponding to key used to digitally sign JWS. Identified resource MUST provide representation in PEM-encoded form. Certificate containing public key MUST be first certificate. MUST use TLS. Use is OPTIONAL.

**"x5c" (X.509 Certificate Chain):** Contains X.509 public key certificate or certificate chain corresponding to key used. Represented as JSON array of base64-encoded (not base64url) DER PKIX certificate value strings. Certificate containing public key MUST be first. Recipient MUST validate certificate chain according to RFC 5280. Use is OPTIONAL.

**"x5t" (X.509 Certificate SHA-1 Thumbprint):** base64url-encoded SHA-1 thumbprint (digest) of DER encoding of X.509 certificate corresponding to key used. Use is OPTIONAL.

**"x5t#S256" (X.509 Certificate SHA-256 Thumbprint):** base64url-encoded SHA-256 thumbprint of DER encoding of X.509 certificate corresponding to key used. Use is OPTIONAL.

**"typ" (Type):** Used by JWS applications to declare media type of this complete JWS. This parameter is ignored by JWS implementations; any processing is performed by JWS application. It is RECOMMENDED that its value be "JWT". Recipient MUST treat it as if "application/" were prepended to any "typ" value not containing '/'. Value "JOSE" indicates JWS or JWE using Compact Serialization; "JOSE+JSON" indicates JWS or JWE using JSON Serialization. Use is OPTIONAL.

**"cty" (Content Type):** Used by JWS applications to declare media type of secured content (payload). Recipient MUST treat it as if "application/" were prepended to any "cty" value not containing '/'. Use is OPTIONAL.

**"crit" (Critical):** Indicates that extensions are being used that MUST be understood and processed. Its value is array listing Header Parameter names present in JOSE Header that use those extensions. If any listed extension Header Parameters are not understood and supported by recipient, JWS is invalid. Producers MUST NOT include names defined by this specification, duplicate names, or names that do not occur in JOSE Header. When used, this Header Parameter MUST be integrity protected (MUST occur only within JWS Protected Header). Use is OPTIONAL. This Header Parameter MUST be understood and processed by implementations.

### 4.2. Public Header Parameter Names

New Header Parameter names should either be registered in IANA registry or be Public Name (containing Collision-Resistant Name). New Header Parameters should be introduced sparingly.

### 4.3. Private Header Parameter Names

Producer and consumer may agree to use Private Names. Unlike Public names, these are subject to collision and should be used with caution.

## 5. Producing and Consuming JWSs

### 5.1. Message Signature or MAC Computation

1. Create content to be used as JWS Payload.
2. Compute `BASE64URL(JWS Payload)`.
3. Create JSON object(s) containing desired set of Header Parameters (JWS Protected Header and/or JWS Unprotected Header).
4. Compute `BASE64URL(UTF8(JWS Protected Header))`. If not present, let this be empty string.
5. Compute JWS Signature over JWS Signing Input `ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' || BASE64URL(JWS Payload))`. "alg" Header Parameter MUST be present in JOSE Header.
6. Compute `BASE64URL(JWS Signature)`.
7. If using JWS JSON Serialization, repeat steps 3-6 for each digital signature or MAC operation.
8. Create desired serialized output.

### 5.2. Message Signature or MAC Validation

When there are multiple JWS Signature values, it is application decision which must successfully validate. In all cases, at least one MUST successfully validate or JWS MUST be considered invalid.

1. Parse JWS representation to extract serialized values for components.
2. Base64url-decode encoded JWS Protected Header (no line breaks/whitespace).
3. Verify result is UTF-8-encoded valid JSON object; let JWS Protected Header be this JSON object.
4. Let JOSE Header be JWS Protected Header (Compact) or union of JWS Protected and Unprotected Headers (JSON). Verify no duplicate Header Parameter names.
5. Verify that implementation understands and can process all required fields.
6. Base64url-decode encoded JWS Payload.
7. Base64url-decode encoded JWS Signature.
8. Validate JWS Signature against JWS Signing Input. "alg" Header Parameter MUST be present. Record whether validation succeeded.
9. If using JWS JSON Serialization, repeat steps 4-8 for each signature/MAC value.
10. If none of validations succeeded, JWS MUST be considered invalid.

**Important:** Even if JWS can be successfully validated, unless algorithm(s) used are acceptable to application, it SHOULD consider JWS to be invalid.

### 5.3. String Comparison Rules

JSON string comparisons MUST be used for all comparisons except where definition explicitly calls for different rules. Only "typ" and "cty" member values do not use these comparison rules (they are case-insensitive for media types).

## 6. Key Identification

Key employed can be identified using Header Parameters "jku", "jwk", "kid", "x5u", "x5c", "x5t", and "x5t#S256". These Header Parameters MUST be integrity protected if information they convey is to be utilized in trust decision; however, if only information used in trust decision is key, these parameters need not be integrity protected, since changing them to cause different key to be used will cause validation to fail.

## 7. Serializations

### 7.1. JWS Compact Serialization

 BASE64URL(UTF8(JWS Protected Header)) || '.' ||
 BASE64URL(JWS Payload) || '.' ||
 BASE64URL(JWS Signature)

Only one signature/MAC is supported and it provides no syntax to represent JWS Unprotected Header value.

### 7.2. JWS JSON Serialization

#### 7.2.1. General JWS JSON Serialization Syntax

 {
 "payload":"<payload contents>",
 "signatures":[
 {"protected":"<integrity-protected header 1 contents>",
 "header":<non-integrity-protected header 1 contents>,
 "signature":"<signature 1 contents>"},
...
 {"protected":"<integrity-protected header N contents>",
 "header":<non-integrity-protected header N contents>,
 "signature":"<signature N contents>"}]
 }

At least one of "protected" and "header" MUST be present for each signature/MAC computation. Header Parameter names in two locations MUST be disjoint.

#### 7.2.2. Flattened JWS JSON Serialization Syntax

 {
 "payload":"<payload contents>",
 "protected":"<integrity-protected header contents>",
 "header":<non-integrity-protected header contents>,
 "signature":"<signature contents>"
 }

"signatures" member MUST NOT be present when using this syntax.

## 8. TLS Requirements

Implementations supporting "jku" and/or "x5u" Header Parameters MUST support TLS. Confidentiality protection MUST be applied using TLS with ciphersuite that provides confidentiality and integrity protection. Identity of service provider encoded in TLS server certificate MUST be verified using procedures described in Section 6 of RFC 6125.

## 9. IANA Considerations (Registry List)

### 9.1. Registered Header Parameters (JWS usage)

| Header Parameter Name | Description |
|---|---|
| `alg` | Algorithm |
| `jku` | JWK Set URL |
| `jwk` | JSON Web Key |
| `kid` | Key ID |
| `x5u` | X.509 URL |
| `x5c` | X.509 Certificate Chain |
| `x5t` | X.509 Certificate SHA-1 Thumbprint |
| `x5t#S256` | X.509 Certificate SHA-256 Thumbprint |
| `typ` | Type |
| `cty` | Content Type |
| `crit` | Critical |

### 9.2. Media Types

- `application/jose` -- JWS or JWE using Compact Serialization
- `application/jose+json` -- JWS or JWE using JSON Serialization

## 10. Security Considerations

### 10.1. Key Entropy and Random Values

Keys are only as strong as amount of entropy used to generate them. Minimum of 128 bits of entropy should be used for all keys. Implementations must randomly generate public/private key pairs, MAC keys, and padding values. Use of inadequate PRNGs to generate cryptographic keys can result in little or no security.

### 10.2. Key Protection

Implementations must protect signer's private key. Compromise permits attacker to masquerade as signer. Implementations must protect MAC key. Compromise may result in undetectable modification of authenticated content.

### 10.3. Key Origin Authentication

Key management technique employed to obtain public keys must authenticate origin of key; otherwise, it is unknown what party signed message. Key management technique for MAC keys must provide data origin authentication.

### 10.4. Cryptographic Agility

See Section 8.1 of JWA for security considerations on cryptographic agility.

### 10.5. Differences between Digital Signatures and MACs

MACs provide for origination identification only under specific circumstances. Private key for signature is normally only in hands of single entity; MAC key needs to be in hands of all entities that use it. Validation of MAC only provides corroboration that message was generated by one of parties that knows symmetric MAC key. MAC validation cannot be used to prove origination to third party.

### 10.6. Algorithm Validation

Some algorithm signatures include information about algorithm used inside signature value (e.g., RSASSA-PKCS1-v1_5 encodes hash function used). Implementations MUST ensure that algorithm information encoded in signature corresponds to that specified with "alg" Header Parameter. Otherwise, attacker could claim strong hash while using weak one.

### 10.7. Algorithm Protection

In some usages of JWS, there is risk of **algorithm substitution attacks**, in which attacker can use existing signature value with different algorithm. This risk arises when:

- Verifiers support multiple algorithms.
- attacker can find another payload producing same signature value with different algorithm.
- crafted payload is valid in application context.

Mitigations:

- Use only algorithms not vulnerable to substitution attacks (all JWA-defined algorithms use SHA-2 hashes, for which no pre-image attacks are known).
- Require "alg" Header Parameter be in JWS Protected Header.
- Include algorithm field in application payload and require matching with "alg" during verification.

### 10.8. Chosen Plaintext Attacks

Creators should not allow third parties to insert arbitrary content without adding entropy not controlled by third party.

### 10.9. Timing Attacks

Timing differences in cryptographic operations must be avoided. When successful operations take different time than unsuccessful ones, attackers may obtain information about keys.

### 10.10. Replay Protection

Applications using JWS can thwart replay attacks by including unique message identifier as integrity-protected content and having recipient verify no replay.

### 10.11. SHA-1 Certificate Thumbprints

SHA-1 hash is used for "x5t" values for compatibility. If effective SHA-1 collision production is developed, attacker could create another certificate with same SHA-1 hash and add it to victim's certificate store (requires write access). "x5t#S256" Header Parameter could be used instead.

### 10.12. JSON Security Considerations

Strict JSON validation is security requirement. Malformed JSON MUST be rejected in its entirety. Header Parameter names MUST be unique. JSON parsers that accept extra characters after valid input MUST consider such JWSs invalid.

### 10.13. Unicode Comparison Security Considerations

Header Parameter names and algorithm names are Unicode strings. Representations must be compared verbatim after escape processing. For example, "sig" and "\u0073ig" must compare as equal, while "SIG", "Sig", "si\u0047" must compare as not equal. Characters outside Basic Multilingual Plane SHOULD be preserved and compared correctly; if not possible, input containing them MUST be rejected.
