# RFC 7517 — JSON Web Key (JWK) (Security-Focused Extract)

> Full specification: RFC 7517 (https://www.rfc-editor.org/rfc/rfc7517)
> Sections included: 2, 3, 4, 5, 6, 7, 8 (registry list only), 9
> Sections omitted: 1 (Introduction), Appendices A-C (examples), 10 (References), Acknowledgements, Author's Address

## 2. Terminology

**JSON Web Key (JWK):** JSON object that represents cryptographic key. Members of object represent properties of key, including its value.

**JWK Set:** JSON object that represents set of JWKs. JSON object MUST have "keys" member, which is array of JWKs.

## 3. Example JWK

 {"kty":"EC",
 "crv":"P-256",
 "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
 "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
 "kid":"Public key used in JWS spec Appendix A.3 example"
 }

## 4. JSON Web Key (JWK) Format

JWK is JSON object that represents cryptographic key. This document defines key parameters that are not algorithm specific and, thus, common to many keys. Each JWK will also have members that are key type specific, defined in Section 6 of JWA.

Member names within JWK MUST be unique. Additional members can be present; if not understood, they MUST be ignored. New member names should either be registered in IANA "JSON Web Key Parameters" registry or be Collision-Resistant Name.

### 4.1. "kty" (Key Type) Parameter

Identifies cryptographic algorithm family used with key, such as "RSA" or "EC". "kty" value is case-sensitive string. This member MUST be present in JWK.

### 4.2. "use" (Public Key Use) Parameter

Identifies intended use of public key. Values defined by this specification:

- `"sig"` -- signature
- `"enc"` -- encryption

"use" value is case-sensitive string. Use is OPTIONAL unless application requires it. When key is used to wrap another key and public key use designation is desired, "enc" value is used. "enc" value is also used for public keys used for key agreement operations.

### 4.3. "key_ops" (Key Operations) Parameter

Identifies operation(s) for which key is intended. Its value is array of key operation values:

- `"sign"` -- compute digital signature or MAC
- `"verify"` -- verify digital signature or MAC
- `"encrypt"` -- encrypt content
- `"decrypt"` -- decrypt content and validate decryption, if applicable
- `"wrapKey"` -- encrypt key
- `"unwrapKey"` -- decrypt key and validate decryption, if applicable
- `"deriveKey"` -- derive key
- `"deriveBits"` -- derive bits not to be used as key

Duplicate key operation values MUST NOT be present. Use is OPTIONAL.

Multiple unrelated key operations SHOULD NOT be specified for key because of potential vulnerabilities with using same key with multiple algorithms. Permitted combinations: "sign" with "verify", "encrypt" with "decrypt", "wrapKey" with "unwrapKey".

"use" and "key_ops" members SHOULD NOT be used together; if both are used, their information MUST be consistent.

### 4.4. "alg" (Algorithm) Parameter

Identifies algorithm intended for use with key. "alg" value is case-sensitive ASCII string. Use is OPTIONAL.

### 4.5. "kid" (Key ID) Parameter

Used to match specific key. Used for instance to choose among set of keys within JWK Set during key rollover. Different keys within JWK Set SHOULD use distinct "kid" values. "kid" value is case-sensitive string. Use is OPTIONAL. When used with JWS or JWE, "kid" value is used to match JWS or JWE "kid" Header Parameter value.

### 4.6. "x5u" (X.509 URL) Parameter

URI that refers to resource for X.509 public key certificate or certificate chain. Identified resource MUST provide representation in PEM-encoded form. Key in first certificate MUST match public key represented by other members of JWK. MUST use TLS. Use is OPTIONAL.

If other members are present, their contents MUST be semantically consistent with related fields in first certificate (e.g., "use" must correspond to usage in certificate, "alg" must correspond to algorithm).

### 4.7. "x5c" (X.509 Certificate Chain) Parameter

Contains chain of one or more PKIX certificates. Represented as JSON array of base64-encoded (not base64url-encoded) DER PKIX certificate value strings. PKIX certificate containing key value MUST be first certificate. Key in first certificate MUST match public key represented by other members of JWK. Use is OPTIONAL.

### 4.8. "x5t" (X.509 Certificate SHA-1 Thumbprint) Parameter

Base64url-encoded SHA-1 thumbprint (digest) of DER encoding of X.509 certificate. Key in certificate MUST match public key represented by other members of JWK. Use is OPTIONAL.

### 4.9. "x5t#S256" (X.509 Certificate SHA-256 Thumbprint) Parameter

Base64url-encoded SHA-256 thumbprint of DER encoding of X.509 certificate. Key in certificate MUST match public key represented by other members of JWK. Use is OPTIONAL.

## 5. JWK Set Format

JWK Set is JSON object that represents set of JWKs. JSON object MUST have "keys" member, with its value being array of JWKs.

Member names within JWK Set MUST be unique. Additional members can be present; if not understood, they MUST be ignored.

Implementations SHOULD ignore JWKs within JWK Set that use "kty" values not understood, that are missing required members, or for which values are out of supported ranges.

### 5.1. "keys" Parameter

Value is array of JWK values. By default, order of JWK values does not imply order of preference.

## 6. String Comparison Rules

Same as those defined in Section 5.3 of JWS.

## 7. Encrypted JWK and Encrypted JWK Set Formats

Access to JWKs containing non-public key material by parties without legitimate access MUST be prevented. Use of Encrypted JWK (JWE with UTF-8 encoding of JWK as its plaintext value) is recommended.

- "cty" Header Parameter value of `"jwk+json"` MUST be used to indicate content is JWK.
- "cty" Header Parameter value of `"jwk-set+json"` MUST be used to indicate content is JWK Set.

Unless application knows encrypted content is JWK/JWK Set by another means, in which case "cty" value would typically be omitted.

## 8. IANA Considerations (Registry Lists)

### 8.1. JSON Web Key Parameters Registry

| Parameter Name | Description | Used with "kty" | Info Class |
|---|---|---|---|
| `kty` | Key Type | * | Public |
| `use` | Public Key Use | * | Public |
| `key_ops` | Key Operations | * | Public |
| `alg` | Algorithm | * | Public |
| `kid` | Key ID | * | Public |
| `x5u` | X.509 URL | * | Public |
| `x5c` | X.509 Certificate Chain | * | Public |
| `x5t` | X.509 Certificate SHA-1 Thumbprint | * | Public |
| `x5t#S256` | X.509 Certificate SHA-256 Thumbprint | * | Public |

### 8.2. JSON Web Key Use Registry

| Use Value | Description |
|---|---|
| `sig` | Digital Signature or MAC |
| `enc` | Encryption |

### 8.3. JSON Web Key Operations Registry

| Key Operation Value | Description |
|---|---|
| `sign` | Compute digital signature or MAC |
| `verify` | Verify digital signature or MAC |
| `encrypt` | Encrypt content |
| `decrypt` | Decrypt content and validate decryption |
| `wrapKey` | Encrypt key |
| `unwrapKey` | Decrypt key and validate decryption |
| `deriveKey` | Derive key |
| `deriveBits` | Derive bits not to be used as key |

### 8.4. JSON Web Key Set Parameters Registry

| Parameter Name | Description |
|---|---|
| `keys` | Array of JWK Values |

### 8.5. Media Types

- `application/jwk+json` -- indicates content is JWK
- `application/jwk-set+json` -- indicates content is JWK Set

## 9. Security Considerations

### 9.1. Key Provenance and Trust

One should place no more trust in data cryptographically secured by key than in method by which it was obtained and in trustworthiness of entity asserting association with key. Any data associated with key obtained in untrusted manner should be treated with skepticism.

Applications make decisions about whether to trust key based on attributes bound to key (names, roles, key origin), not key itself. Two example mechanisms for binding attributes:

1. **PKIX certificates:** Include certificate in JWK's "x5c" member. If application validates certificate and verifies JWK corresponds to subject public key, JWK can be associated with certificate's attributes (subject name, SANs, extended key usages, signature chain).

2. **JSON Web Tokens:** JWT can associate attributes with JWK by referencing JWK as claim. JWK can be included directly or via TLS-secured URI.

TLS Requirements in Section 8 of JWS also apply, with "x5u" being feature using TLS.

### 9.2. Preventing Disclosure of Non-public Key Information

Private and symmetric keys MUST be protected from disclosure to unintended parties. One recommended means is to encrypt JWKs or JWK Sets containing them by using JWK/JWK Set value as plaintext of JWE.

Security considerations in RFC 3447 and RFC 6030 about protecting private and symmetric keys, key usage, and information leakage also apply.

### 9.3. RSA Private Key Representations and Blinding

RSA Key blinding operation (defense against some timing attacks) requires all RSA key values "n", "e", and "d". Some representations do not include public exponent "e" (e.g., Java RSAPrivateKeySpec API). To enable RSA key blinding, such representations should be avoided. Use RSAPrivateCrtKeySpec in Java instead.

### 9.4. Key Entropy and Random Values

See Section 10.1 of JWS for security considerations on key entropy and random values.
