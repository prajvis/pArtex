# RFC 7516 — JSON Web Encryption (JWE) (Security-Focused Extract)

> Full specification: RFC 7516 (https://www.rfc-editor.org/rfc/rfc7516)
> Sections included: 2, 3, 4, 5, 6, 7, 8, 9 (distinguishing JWS/JWE), 10 (registry list only), 11
> Sections omitted: 1 (Introduction), Appendices A-B (examples), 12 (References), Acknowledgements, Authors' Addresses

## 2. Terminology

Terms defined by JWS specification: "JSON Web Signature (JWS)", "Base64url Encoding", "Collision-Resistant Name", "Header Parameter", "JOSE Header", and "StringOrURI".

**JSON Web Encryption (JWE):** data structure representing encrypted and integrity-protected message.

**Authenticated Encryption with Associated Data (AEAD):** Encrypts plaintext, allows Additional Authenticated Data to be specified, and provides integrated content integrity check. Accepts two inputs (plaintext, AAD) and produces two outputs (ciphertext, Authentication Tag). AES GCM is one such algorithm.

**Additional Authenticated Data (AAD):** input to AEAD operation that is integrity protected but not encrypted.

**Authentication Tag:** output of AEAD operation ensuring integrity of ciphertext and AAD. Some algorithms may not use one (empty octet sequence).

**Content Encryption Key (CEK):** symmetric key for AEAD algorithm used to encrypt plaintext to produce ciphertext and Authentication Tag.

**JWE Encrypted Key:** Encrypted Content Encryption Key value. For some algorithms, this is empty octet sequence.

**JWE Initialization Vector:** IV value used when encrypting plaintext. For some algorithms, this is empty octet sequence.

**JWE AAD:** Additional value to be integrity protected by authenticated encryption operation. Can only be present when using JWE JSON Serialization.

**JWE Ciphertext:** Ciphertext value resulting from authenticated encryption of plaintext with AAD.

**JWE Authentication Tag:** Authentication Tag value resulting from authenticated encryption.

**JWE Protected Header:** JSON object containing Header Parameters that are integrity protected by authenticated encryption. For JWE Compact Serialization, this comprises entire JOSE Header.

**JWE Shared Unprotected Header:** Header Parameters that apply to all recipients but are not integrity protected. Can only be present when using JWE JSON Serialization.

**JWE Per-Recipient Unprotected Header:** Header Parameters that apply to single recipient, not integrity protected. Can only be present when using JWE JSON Serialization.

**Key Management Modes:**

| Mode | Description |
|---|---|
| Key Encryption | CEK value is encrypted using asymmetric encryption algorithm |
| Key Wrapping | CEK value is encrypted using symmetric key wrapping algorithm |
| Direct Key Agreement | Key agreement algorithm used to agree upon CEK value |
| Key Agreement with Key Wrapping | Key agreement used to agree upon symmetric key that wraps CEK |
| Direct Encryption | CEK value is shared secret symmetric key value |

## 3. JWE Overview

JWE represents these logical values:

- JOSE Header
- JWE Encrypted Key
- JWE Initialization Vector
- JWE AAD
- JWE Ciphertext
- JWE Authentication Tag

JOSE Header is union of:

- JWE Protected Header
- JWE Shared Unprotected Header
- JWE Per-Recipient Unprotected Header

JWE utilizes authenticated encryption to ensure confidentiality and integrity of plaintext and integrity of JWE Protected Header and JWE AAD.

### 3.1. JWE Compact Serialization Overview

No JWE Shared Unprotected Header or JWE Per-Recipient Unprotected Header are used. JOSE Header and JWE Protected Header are same.

 BASE64URL(UTF8(JWE Protected Header)) || '.' ||
 BASE64URL(JWE Encrypted Key) || '.' ||
 BASE64URL(JWE Initialization Vector) || '.' ||
 BASE64URL(JWE Ciphertext) || '.' ||
 BASE64URL(JWE Authentication Tag)

### 3.2. JWE JSON Serialization Overview

JWE is represented as JSON object containing some or all of these eight members:

 "protected" -- BASE64URL(UTF8(JWE Protected Header))
 "unprotected" -- JWE Shared Unprotected Header
 "header" -- JWE Per-Recipient Unprotected Header
 "encrypted_key" -- BASE64URL(JWE Encrypted Key)
 "iv" -- BASE64URL(JWE Initialization Vector)
 "ciphertext" -- BASE64URL(JWE Ciphertext)
 "tag" -- BASE64URL(JWE Authentication Tag)
 "aad" -- BASE64URL(JWE AAD)

## 4. JOSE Header

Header Parameter names MUST be unique (same rules as JWS Section 4). JWSs and JWEs share common Header Parameter space.

### 4.1. Registered Header Parameter Names

**"alg" (Algorithm):** Same as JWS, except identifies cryptographic algorithm used to encrypt or determine value of CEK. MUST be present and MUST be understood.

**"enc" (Encryption Algorithm):** Identifies content encryption algorithm (AEAD algorithm with specified key length). MUST be present and MUST be understood. "enc" value is case-sensitive ASCII string containing StringOrURI value.

**"zip" (Compression Algorithm):** Compression applied to plaintext before encryption. Defined value: "DEF" (DEFLATE). When used, MUST be integrity protected (MUST occur only within JWE Protected Header). Use is OPTIONAL. MUST be understood and processed.

**"jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256":** Same meaning, syntax, and processing as JWS, except key references public key to which JWE was encrypted (used to determine private key needed to decrypt).

**"typ" (Type):** Same as JWS, except type is that of this complete JWE.

**"cty" (Content Type):** Same as JWS, except type is that of secured content (plaintext).

**"crit" (Critical):** Same as JWS, except referring to JWE Header Parameters.

## 5. Producing and Consuming JWEs

### 5.1. Message Encryption

1. Determine Key Management Mode from "alg" Header Parameter.
2. When Key Wrapping, Key Encryption, or Key Agreement with Key Wrapping: generate random CEK. CEK MUST have length equal to that required for content encryption algorithm.
3. When Direct Key Agreement or Key Agreement with Key Wrapping: use key agreement algorithm to compute agreed upon key.
4. When Key Wrapping, Key Encryption, or Key Agreement with Key Wrapping: encrypt CEK to recipient to produce JWE Encrypted Key.
5. When Direct Key Agreement or Direct Encryption: let JWE Encrypted Key be empty octet sequence.
6. When Direct Encryption: let CEK be shared symmetric key.
7. Compute `BASE64URL(JWE Encrypted Key)`.
8. If using JWE JSON Serialization, repeat steps 1-7 for each recipient.
9. Generate random JWE Initialization Vector (if required for algorithm).
10. Compute `BASE64URL(JWE Initialization Vector)`.
11. If "zip" parameter was included, compress plaintext.
12. Create JOSE Header JSON object(s).
13. Compute Encoded Protected Header `BASE64URL(UTF8(JWE Protected Header))`.
14. Let Additional Authenticated Data be `ASCII(Encoded Protected Header)`. If JWE AAD is present (JWE JSON Serialization only), use `ASCII(Encoded Protected Header || '.' || BASE64URL(JWE AAD))`.
15. Encrypt using CEK, JWE IV, and AAD value to create JWE Ciphertext and JWE Authentication Tag.
16. Compute `BASE64URL(JWE Ciphertext)`.
17. Compute `BASE64URL(JWE Authentication Tag)`.
18. If JWE AAD present, compute `BASE64URL(JWE AAD)`.
19. Create desired serialized output.

### 5.2. Message Decryption

When there are multiple recipients, at least one recipient's encrypted content MUST successfully validate or JWE MUST be considered invalid.

1. Parse JWE representation to extract serialized values.
2. Base64url decode encoded representations (no line breaks/whitespace).
3. Verify that JWE Protected Header is valid JSON object.
4. Let JOSE Header be JWE Protected Header (Compact) or union of Protected, Shared Unprotected, and Per-Recipient Unprotected Headers. Verify no duplicate Header Parameter names.
5. Verify implementation understands all required fields.
6. Determine Key Management Mode from "alg".
7. Verify that JWE uses key known to recipient.
8. When Direct Key Agreement or Key Agreement with Key Wrapping: use key agreement algorithm.
9. When Key Wrapping, Key Encryption, or Key Agreement with Key Wrapping: decrypt JWE Encrypted Key to produce CEK. CEK MUST have correct length.
10. When Direct Key Agreement or Direct Encryption: verify JWE Encrypted Key is empty.
11. When Direct Encryption: let CEK be shared symmetric key.
12. Record whether CEK could be successfully determined.
13. If using JWE JSON Serialization, repeat steps 4-12 for each recipient.
14. Compute Encoded Protected Header value.
15. Let AAD be `ASCII(Encoded Protected Header)`, or include JWE AAD if present.
16. Decrypt JWE Ciphertext using CEK, IV, AAD, and Authentication Tag. Reject without emitting decrypted output if Authentication Tag is incorrect.
17. If "zip" was included, uncompress decrypted plaintext.
18. If no recipient succeeded, JWE MUST be considered invalid.

**Important:** Even if JWE can be successfully decrypted, unless algorithms used are acceptable to application, it SHOULD consider JWE invalid.

## 6. Key Identification

Same methods as JWS Section 6, except key being identified is public key to which JWE was encrypted.

## 7. Serializations

### 7.1. JWE Compact Serialization

 BASE64URL(UTF8(JWE Protected Header)) || '.' ||
 BASE64URL(JWE Encrypted Key) || '.' ||
 BASE64URL(JWE Initialization Vector) || '.' ||
 BASE64URL(JWE Ciphertext) || '.' ||
 BASE64URL(JWE Authentication Tag)

Only one recipient is supported. No syntax for JWE Shared Unprotected Header, JWE Per-Recipient Unprotected Header, or JWE AAD values.

### 7.2. JWE JSON Serialization

#### 7.2.1. General JWE JSON Serialization Syntax

 {
 "protected":"<integrity-protected shared header contents>",
 "unprotected":<non-integrity-protected shared header contents>,
 "recipients":[
 {"header":<per-recipient unprotected header 1 contents>,
 "encrypted_key":"<encrypted key 1 contents>"},
...
 {"header":<per-recipient unprotected header N contents>,
 "encrypted_key":"<encrypted key N contents>"}],
 "aad":"<additional authenticated data contents>",
 "iv":"<initialization vector contents>",
 "ciphertext":"<ciphertext contents>",
 "tag":"<authentication tag contents>"
 }

All recipients use same JWE Protected Header, JWE IV, JWE Ciphertext, and JWE Authentication Tag. "enc" Header Parameter value and its parameters MUST be same for all recipients.

#### 7.2.2. Flattened JWE JSON Serialization Syntax

 {
 "protected":"<integrity-protected header contents>",
 "unprotected":<non-integrity-protected header contents>,
 "header":<more non-integrity-protected header contents>,
 "encrypted_key":"<encrypted key contents>",
 "aad":"<additional authenticated data contents>",
 "iv":"<initialization vector contents>",
 "ciphertext":"<ciphertext contents>",
 "tag":"<authentication tag contents>"
 }

"recipients" member MUST NOT be present when using this syntax.

## 8. TLS Requirements

Same as defined in Section 8 of JWS.

## 9. Distinguishing between JWS and JWE Objects

- **Compact Serialization:** JWSs have 3 segments (2 period characters). JWEs have 5 segments (4 period characters).
- **JSON Serialization:** JWSs have "payload" member. JWEs have "ciphertext" member.
- **JOSE Header "alg" value:** If it represents digital signature or MAC algorithm (or "none"), it is JWS; if it represents Key Encryption, Key Wrapping, Direct Key Agreement, Key Agreement with Key Wrapping, or Direct Encryption, it is JWE.
- **"enc" member:** If "enc" member exists, it is JWE; otherwise, it is JWS.

## 10. IANA Considerations (Registry List)

### 10.1. Registered Header Parameters (JWE usage)

| Header Parameter Name | Description |
|---|---|
| `alg` | Algorithm |
| `enc` | Encryption Algorithm |
| `zip` | Compression Algorithm |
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

## 11. Security Considerations

### 11.1. Key Entropy and Random Values

See JWS Section 10.1. Additionally, random values are used for Content Encryption Keys (CEKs) and Initialization Vectors (IVs) when performing encryption.

### 11.2. Key Protection

See JWS Section 10.2. Additionally, implementations performing encryption must protect key encryption key and Content Encryption Key. Compromise of key encryption key may result in disclosure of all contents protected with that key. Compromise of CEK may result in disclosure of associated encrypted content.

### 11.3. Using Matching Algorithm Strengths

Algorithms of matching strengths should be used together. For instance, when AES Key Wrap is used with given key size, using same key size for AES GCM is recommended. Effective security is determined by weaker of two algorithms.

### 11.4. Adaptive Chosen-Ciphertext Attacks

Particular care must be taken not to allow JWE recipient to be used as oracle for decrypting messages. Attacker may modify "alg" Header Parameter from "RSA-OAEP" to "RSA1_5" to generate formatting error that can be detected and used to recover CEK even if RSAES-OAEP was used. It is therefore particularly important to **report all formatting errors as single error** when encrypted content is rejected.

This type of attack can be prevented by **restricting use of key to limited set of algorithms -- usually one**. If key is marked as being for "RSA-OAEP" only, any attempt to decrypt using "RSA1_5" with that key should fail immediately due to invalid use of key.

### 11.5. Timing Attacks

Recipient MUST NOT distinguish between format, padding, and length errors of encrypted keys. It is strongly recommended that upon receiving improperly formatted key, recipient substitute randomly generated CEK and proceed to next step, to mitigate timing attacks.
