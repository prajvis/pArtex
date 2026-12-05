# RFC 7518 — JSON Web Algorithms (JWA) (Security-Focused Extract)

> Full specification: RFC 7518 (https://www.rfc-editor.org/rfc/rfc7518)
> Sections included: 3, 4, 5, 6, 7 (algorithm tables only), 8
> Sections omitted: 1 (Introduction), 2 (Terminology), 9 (Internationalization), 10 (References), Appendices A-C, Acknowledgements

## 3. Cryptographic Algorithms for Digital Signatures and MACs

JWS uses cryptographic algorithms to digitally sign or create MAC of contents of JWS Protected Header and JWS Payload.

### 3.1. "alg" Header Parameter Values for JWS

| "alg" Value | Algorithm | Implementation Requirements |
|---|---|---|
| HS256 | HMAC using SHA-256 | Required |
| HS384 | HMAC using SHA-384 | Optional |
| HS512 | HMAC using SHA-512 | Optional |
| RS256 | RSASSA-PKCS1-v1_5 using SHA-256 | Recommended |
| RS384 | RSASSA-PKCS1-v1_5 using SHA-384 | Optional |
| RS512 | RSASSA-PKCS1-v1_5 using SHA-512 | Optional |
| ES256 | ECDSA using P-256 and SHA-256 | Recommended+ |
| ES384 | ECDSA using P-384 and SHA-384 | Optional |
| ES512 | ECDSA using P-521 and SHA-512 | Optional |
| PS256 | RSASSA-PSS using SHA-256 and MGF1 with SHA-256 | Optional |
| PS384 | RSASSA-PSS using SHA-384 and MGF1 with SHA-384 | Optional |
| PS512 | RSASSA-PSS using SHA-512 and MGF1 with SHA-512 | Optional |
| none | No digital signature or MAC performed | Optional |

"+" indicates requirement strength is likely to be increased in future version.

### 3.2. HMAC with SHA-2 Functions

Hash-based Message Authentication Codes (HMACs) enable one to use secret plus cryptographic hash function to generate MAC. This can demonstrate that whoever generated MAC was in possession of MAC key. Algorithm for implementing and validating HMACs is provided in RFC 2104.

Key of same size as hash output (for instance, 256 bits for "HS256") or larger MUST be used with this algorithm. (This requirement is based on Section 5.3.4 of NIST SP 800-107, which states that effective security strength is minimum of security strength of key and two times size of internal hash value.)

HMAC SHA-256 MAC is generated per RFC 2104, using SHA-256 as hash algorithm "H", using JWS Signing Input as "text" value, and using shared key. HMAC output value is JWS Signature.

| "alg" Param Value | MAC Algorithm |
|---|---|
| HS256 | HMAC using SHA-256 |
| HS384 | HMAC using SHA-384 |
| HS512 | HMAC using SHA-512 |

Comparison of computed HMAC value to JWS Signature value MUST be done in **constant-time manner** to thwart timing attacks. Alternatively, computed HMAC value can be base64url encoded and compared to received encoded JWS Signature value (also in constant-time manner).

Minimum key sizes and result values: 384 bits each for HMAC SHA-384, 512 bits each for HMAC SHA-512.

### 3.3. Digital Signature with RSASSA-PKCS1-v1_5

Uses RSASSA-PKCS1-v1_5 digital signature algorithm as defined in Section 8.2 of RFC 3447 (PKCS #1), using SHA-2 hash functions.

Key of size **2048 bits or larger** MUST be used with these algorithms.

RSASSA-PKCS1-v1_5 SHA-256 digital signature is generated as follows: generate digital signature of JWS Signing Input using RSASSA-PKCS1-v1_5-SIGN and SHA-256 hash function with desired private key. This is JWS Signature value.

| "alg" Param Value | Digital Signature Algorithm |
|---|---|
| RS256 | RSASSA-PKCS1-v1_5 using SHA-256 |
| RS384 | RSASSA-PKCS1-v1_5 using SHA-384 |
| RS512 | RSASSA-PKCS1-v1_5 using SHA-512 |

Validation: submit JWS Signing Input, JWS Signature, and public key to RSASSA-PKCS1-v1_5-VERIFY algorithm using corresponding hash function.

### 3.4. Digital Signature with ECDSA

Elliptic Curve Digital Signature Algorithm (ECDSA) provides equivalent security to RSA cryptography but using shorter key sizes and with greater processing speed. ECDSA digital signatures will be substantially smaller than equivalently strong RSA digital signatures.

This specification defines use of ECDSA with P-256 curve and SHA-256, ECDSA with P-384 and SHA-384, and ECDSA with P-521 and SHA-512.

**Signature generation (ECDSA P-256 SHA-256):**

1. Generate digital signature of JWS Signing Input using ECDSA P-256 SHA-256 with desired private key. Output will be pair (R, S), where R and S are 256-bit unsigned integers.
2. Turn R and S into octet sequences in big-endian order, with each array being 32 octets long. Octet sequence representations MUST NOT be shortened to omit any leading zero octets.
3. Concatenate two octet sequences in order R and then S.
4. Resulting 64-octet sequence is JWS Signature value.

| "alg" Value | Curve | Hash | Signature Size |
|---|---|---|---|
| ES256 | P-256 | SHA-256 | 64 octets (R=32, S=32) |
| ES384 | P-384 | SHA-384 | 96 octets (R=48, S=48) |
| ES512 | P-521 | SHA-512 | 132 octets (R=66, S=66) |

**Validation (ECDSA P-256 SHA-256):**

1. JWS Signature value MUST be 64-octet sequence. If it is not, validation has failed.
2. Split 64-octet sequence into two 32-octet sequences. First represents R and second S. Values are in big-endian octet order per SEC1 Section 2.3.7.
3. Submit JWS Signing Input, R, S, and public key (x, y) to ECDSA P-256 SHA-256 validator.

Note: For P-521, each 521-bit integer is represented using 528 bits in 66 octets (zero-valued high-order padding bits are added when needed to round up to multiple of 8 bits).

### 3.5. Digital Signature with RSASSA-PSS

Uses RSASSA-PSS as defined in Section 8.1 of RFC 3447 with MGF1 mask generation function and SHA-2 hash functions, always using same hash function for both RSASSA-PSS hash function and MGF1 hash function. Size of salt value is same size as hash function output. All other algorithm parameters use defaults specified in Appendix A.2.3 of RFC 3447.

Key of size **2048 bits or larger** MUST be used with this algorithm.

| "alg" Param Value | Digital Signature Algorithm |
|---|---|
| PS256 | RSASSA-PSS using SHA-256 and MGF1 with SHA-256 |
| PS384 | RSASSA-PSS using SHA-384 and MGF1 with SHA-384 |
| PS512 | RSASSA-PSS using SHA-512 and MGF1 with SHA-512 |

Validation: submit JWS Signing Input, JWS Signature, and public key to RSASSA-PSS-VERIFY algorithm using appropriate hash function in both roles.

### 3.6. Using Algorithm "none"

JWSs MAY also be created that do not provide integrity protection. Such JWS is called Unsecured JWS. Unsecured JWS uses "alg" value "none" and is formatted identically to other JWSs, but MUST use empty octet sequence as its JWS Signature value. Recipients MUST verify that JWS Signature value is empty octet sequence.

Implementations that support Unsecured JWSs MUST NOT accept such objects as valid unless application specifies that it is acceptable for specific object to not be integrity protected. Implementations MUST NOT accept Unsecured JWSs by default. To mitigate downgrade attacks, applications MUST NOT signal acceptance of Unsecured JWSs at global level, and SHOULD signal acceptance on per-object basis. See Section 8.5 for security considerations.

## 4. Cryptographic Algorithms for Key Management

JWE uses cryptographic algorithms to encrypt or determine Content Encryption Key (CEK).

### 4.1. "alg" Header Parameter Values for JWE

| "alg" Value | Key Management Algorithm | Extra Header Params | Implementation Requirements |
|---|---|---|---|
| RSA1_5 | RSAES-PKCS1-v1_5 | (none) | Recommended- |
| RSA-OAEP | RSAES OAEP using default parameters | (none) | Recommended+ |
| RSA-OAEP-256 | RSAES OAEP using SHA-256 and MGF1 with SHA-256 | (none) | Optional |
| A128KW | AES Key Wrap using 128-bit key | (none) | Recommended |
| A192KW | AES Key Wrap using 192-bit key | (none) | Optional |
| A256KW | AES Key Wrap using 256-bit key | (none) | Recommended |
| dir | Direct use of shared symmetric key as CEK | (none) | Recommended |
| ECDH-ES | ECDH-ES using Concat KDF | epk, apu, apv | Recommended+ |
| ECDH-ES+A128KW | ECDH-ES using Concat KDF and CEK wrapped with "A128KW" | epk, apu, apv | Recommended |
| ECDH-ES+A192KW | ECDH-ES using Concat KDF and CEK wrapped with "A192KW" | epk, apu, apv | Optional |
| ECDH-ES+A256KW | ECDH-ES using Concat KDF and CEK wrapped with "A256KW" | epk, apu, apv | Recommended |
| A128GCMKW | Key wrapping with AES GCM using 128-bit key | iv, tag | Optional |
| A192GCMKW | Key wrapping with AES GCM using 192-bit key | iv, tag | Optional |
| A256GCMKW | Key wrapping with AES GCM using 256-bit key | iv, tag | Optional |
| PBES2-HS256+A128KW | PBES2 with HMAC SHA-256 and "A128KW" wrapping | p2s, p2c | Optional |
| PBES2-HS384+A192KW | PBES2 with HMAC SHA-384 and "A192KW" wrapping | p2s, p2c | Optional |
| PBES2-HS512+A256KW | PBES2 with HMAC SHA-512 and "A256KW" wrapping | p2s, p2c | Optional |

"+" indicates requirement strength likely to be increased. "-" indicates likely to be decreased. All but "dir" and "ECDH-ES" produce JWE Encrypted Key value.

### 4.2. Key Encryption with RSAES-PKCS1-v1_5

"alg" value "RSA1_5" is used for this algorithm. Key of size **2048 bits or larger** MUST be used with this algorithm.

### 4.3. Key Encryption with RSAES OAEP

Two sets of parameters are defined:
- **RSA-OAEP:** Default parameters (SHA-1 hash function, MGF1 with SHA-1 mask generation function).
- **RSA-OAEP-256:** SHA-256 hash function, MGF1 with SHA-256 mask generation function.

Key of size **2048 bits or larger** MUST be used with these algorithms. (Based on Table 4 of NIST SP 800-57, which requires 112 bits of security for new uses, and Table 2 which states that 2048-bit RSA keys provide 112 bits of security.)

### 4.4. Key Wrapping with AES Key Wrap

Uses AES Key Wrap Algorithm (RFC 3394) with default initial value specified in Section 2.2.3.1 of that document.

| "alg" Param Value | Key Management Algorithm |
|---|---|
| A128KW | AES Key Wrap with default initial value using 128-bit key |
| A192KW | AES Key Wrap with default initial value using 192-bit key |
| A256KW | AES Key Wrap with default initial value using 256-bit key |

### 4.5. Direct Encryption with Shared Symmetric Key

Shared symmetric key is used directly as Content Encryption Key (CEK) value for "enc" algorithm. Empty octet sequence is used as JWE Encrypted Key value. "alg" value is "dir".

Refer to security considerations on key lifetimes in Section 8.2 and AES GCM in Section 8.4 when considering direct encryption.

### 4.6. Key Agreement with ECDH-ES

Uses Elliptic Curve Diffie-Hellman Ephemeral Static (RFC 6090) with Concat KDF (Section 5.8.1 of NIST SP 800-56A). Key agreement result can be used in one of two ways:

1. **Direct Key Agreement mode:** Directly as CEK for "enc" algorithm. Output of Concat KDF MUST be key of same length as that used by "enc" algorithm. Empty octet sequence is used as JWE Encrypted Key value. "alg" value is "ECDH-ES".
2. **Key Agreement with Key Wrapping mode:** As symmetric key used to wrap CEK with "A128KW", "A192KW", or "A256KW" algorithms. Output of Concat KDF MUST be key of length needed for specified key wrapping algorithm.

New ephemeral public key value MUST be generated for each key agreement operation.

**Header Parameters for ECDH Key Agreement:**

- **"epk" (Ephemeral Public Key):** ephemeral public key value created by originator. Represented as JWK public key value. MUST contain only public key parameters and SHOULD contain only minimum JWK parameters necessary. MUST be present when these algorithms are used.
- **"apu" (Agreement PartyUInfo):** Base64url-encoded string containing info about producer. OPTIONAL. MUST be understood and processed by implementations when these algorithms are used.
- **"apv" (Agreement PartyVInfo):** Base64url-encoded string containing info about recipient. OPTIONAL. MUST be understood and processed by implementations when these algorithms are used.

**Key Derivation for ECDH Key Agreement:**

Uses Concat KDF with SHA-256 as Digest Method. Parameters:

- **Z:** shared secret Z as octet sequence.
- **keydatalen:** Number of bits in desired output key. For "ECDH-ES", this is length of key used by "enc" algorithm. For "ECDH-ES+A128KW", "ECDH-ES+A192KW", and "ECDH-ES+A256KW", this is 128, 192, and 256 respectively.
- **AlgorithmID:** `Datalen || Data`. In Direct Key Agreement case, Data = octets of ASCII representation of "enc" Header Parameter value. In Key Agreement with Key Wrapping case, Data = octets of ASCII representation of "alg" Header Parameter value.
- **PartyUInfo:** `Datalen || Data` from base64url decoding "apu", or `0 || empty` if absent.
- **PartyVInfo:** `Datalen || Data` from base64url decoding "apv", or `0 || empty` if absent.
- **SuppPubInfo:** keydatalen as 32-bit big-endian integer.
- **SuppPrivInfo:** Empty octet sequence.

"apu" and "apv" values MUST be distinct, when used.

### 4.7. Key Encryption with AES GCM

Uses AES in Galois/Counter Mode. Use of IV of size 96 bits is REQUIRED. Requested Authentication Tag output MUST be 128 bits. AAD value used is empty octet string.

| "alg" Param Value | Key Management Algorithm |
|---|---|
| A128GCMKW | Key wrapping with AES GCM using 128-bit key |
| A192GCMKW | Key wrapping with AES GCM using 192-bit key |
| A256GCMKW | Key wrapping with AES GCM using 256-bit key |

**Header Parameters:**

- **"iv" (Initialization Vector):** Base64url-encoded 96-bit IV value. MUST be present.
- **"tag" (Authentication Tag):** Base64url-encoded 128-bit Authentication Tag. MUST be present.

### 4.8. Key Encryption with PBES2

Derives key encryption key from user-supplied password using PBES2 (Section 6.2 of RFC 2898), then encrypts JWE CEK using derived key. Uses HMAC SHA-2 algorithms as Pseudorandom Function (PRF) for PBKDF2 and AES Key Wrap for encryption scheme. Password input MUST be UTF-8 encoded if represented as text string.

| "alg" Param Value | Key Management Algorithm |
|---|---|
| PBES2-HS256+A128KW | PBES2 with HMAC SHA-256 and "A128KW" wrapping |
| PBES2-HS384+A192KW | PBES2 with HMAC SHA-384 and "A192KW" wrapping |
| PBES2-HS512+A256KW | PBES2 with HMAC SHA-512 and "A256KW" wrapping |

Derived-key lengths: 16, 24, and 32 octets respectively.

**Header Parameters:**

- **"p2s" (PBES2 Salt Input):** `BASE64URL(Salt Input)`. Salt Input of 8 or more octets MUST be used. New Salt Input MUST be generated randomly for every encryption operation. Actual salt value is `UTF8(Alg) || 0x00 || Salt Input`. MUST be present.
- **"p2c" (PBES2 Count):** PBKDF2 iteration count (positive JSON integer). Minimum iteration count of 1000 is RECOMMENDED. MUST be present.

## 5. Cryptographic Algorithms for Content Encryption

JWE uses cryptographic algorithms to encrypt and integrity-protect plaintext and to integrity-protect Additional Authenticated Data.

### 5.1. "enc" Header Parameter Values for JWE

| "enc" Value | Content Encryption Algorithm | Implementation Requirements |
|---|---|---|
| A128CBC-HS256 | AES_128_CBC_HMAC_SHA_256 authenticated encryption | Required |
| A192CBC-HS384 | AES_192_CBC_HMAC_SHA_384 authenticated encryption | Optional |
| A256CBC-HS512 | AES_256_CBC_HMAC_SHA_512 authenticated encryption | Required |
| A128GCM | AES GCM using 128-bit key | Recommended |
| A192GCM | AES GCM using 192-bit key | Optional |
| A256GCM | AES GCM using 256-bit key | Recommended |

All also use JWE Initialization Vector value and produce JWE Ciphertext and JWE Authentication Tag values.

### 5.2. AES_CBC_HMAC_SHA2 Algorithms

Composition of AES in CBC mode with PKCS #7 padding and HMAC operations.

**Encryption process:**

1. Secondary keys MAC_KEY and ENC_KEY are generated from input key K:
 - MAC_KEY consists of initial MAC_KEY_LEN octets of K, in order.
 - ENC_KEY consists of final ENC_KEY_LEN octets of K, in order.
 - Note: MAC key comes before encryption key in K; this is opposite order of algorithm name "AES_CBC_HMAC_SHA2".
2. IV is 128-bit value generated randomly.
3. Plaintext is CBC encrypted with PKCS #7 padding using ENC_KEY and IV, producing ciphertext E.
4. AL = number of bits in AAD expressed as 64-bit unsigned big-endian integer.
5. Authentication Tag T = first T_LEN octets of `HMAC(MAC_KEY, A || IV || E || AL)`.
6. Return E and T.

Summary: `MAC_KEY = initial MAC_KEY_LEN octets of K`, `ENC_KEY = final ENC_KEY_LEN octets of K`, `E = CBC-PKCS7-ENC(ENC_KEY, P)`, `M = MAC(MAC_KEY, A || IV || E || AL)`, `T = initial T_LEN octets of M`.

**Decryption process:**

1. Derive MAC_KEY and ENC_KEY from K as in encryption.
2. Compute HMAC with same inputs. Compare first MAC_KEY length bits to T. If values differ, discard all data, return FAIL, and halt. (See JWE Section 11.5 for thwarting timing attacks.)
3. Decrypt E using CBC with ENC_KEY and IV, check and remove PKCS #7 padding.
4. Return plaintext.

**Instantiations:**

| Algorithm | Key K Length | ENC_KEY_LEN | MAC_KEY_LEN | Hash | T_LEN |
|---|---|---|---|---|---|
| AES_128_CBC_HMAC_SHA_256 | 32 octets | 16 | 16 | SHA-256 | 16 |
| AES_192_CBC_HMAC_SHA_384 | 48 octets | 24 | 24 | SHA-384 | 24 |
| AES_256_CBC_HMAC_SHA_512 | 64 octets | 32 | 32 | SHA-512 | 32 |

CEK is used as secret key K.

### 5.3. Content Encryption with AES GCM

CEK is used as encryption key. Use of IV of size 96 bits is REQUIRED. Requested Authentication Tag output MUST be 128 bits, regardless of key size.

| "enc" Param Value | Content Encryption Algorithm |
|---|---|
| A128GCM | AES GCM using 128-bit key |
| A192GCM | AES GCM using 192-bit key |
| A256GCM | AES GCM using 256-bit key |

## 6. Cryptographic Algorithms for Keys

JSON Web Key (JWK) is JSON data structure that represents cryptographic key. These keys can be either asymmetric or symmetric, and can hold both public and private information.

### 6.1. "kty" (Key Type) Parameter Values

| "kty" Value | Key Type | Implementation Requirements |
|---|---|---|
| EC | Elliptic Curve | Recommended+ |
| RSA | RSA | Required |
| oct | Octet sequence (symmetric keys) | Required |

### 6.2. Parameters for Elliptic Curve Keys

**Public key parameters (MUST be present for all EC public keys):**

| Parameter | Description | Required For | Info Class |
|---|---|---|---|
| `crv` | Curve: "P-256", "P-384", "P-521" | Public keys | Public |
| `x` | X Coordinate (base64url of octet string, full curve size) | Public keys | Public |
| `y` | Y Coordinate (base64url of octet string, full curve size) | Public keys (P-256, P-384, P-521) | Public |

Length of `x` and `y` octet strings MUST be full size of coordinate for curve specified in "crv" (e.g., if "crv" is "P-521", octet string must be 66 octets long).

SEC1 point compression is not supported for any of these three curves.

**Private key parameters:**

| Parameter | Description | Info Class |
|---|---|---|
| `d` | ECC Private Key (base64url of octet string, length = ceiling(log-base-2(n)/8) octets where n is order of curve) | Private |

### 6.3. Parameters for RSA Keys

**Public key parameters (MUST be present for RSA public keys):**

| Parameter | Description | Info Class |
|---|---|---|
| `n` | Modulus (Base64urlUInt-encoded) | Public |
| `e` | Exponent (Base64urlUInt-encoded; 65537 = "AQAB") | Public |

Note: some cryptographic libraries prefix extra zero-valued octet to modulus representations they return (e.g., returning 257 octets for 2048-bit key than 256). Implementations must omit extra octet from base64url-encoded representation.

**Private key parameters:**

| Parameter | Description | Info Class |
|---|---|---|
| `d` | Private Exponent (Base64urlUInt-encoded) | Private, REQUIRED for private keys |
| `p` | First Prime Factor | Private |
| `q` | Second Prime Factor | Private |
| `dp` | First Factor CRT Exponent | Private |
| `dq` | Second Factor CRT Exponent | Private |
| `qi` | First CRT Coefficient | Private |
| `oth` | Other Primes Info (array, only when >2 primes used) | Private |

If producer includes any of p, q, dp, dq, qi, then all of others MUST be present, with exception of "oth", which MUST only be present when more than two prime factors were used. If consumer does not support private keys with more than two primes and encounters "oth", it MUST NOT use key.

Each "oth" array element contains: `r` (prime factor), `d` (factor CRT exponent), `t` (factor CRT coefficient), all Base64urlUInt-encoded.

### 6.4. Parameters for Symmetric Keys

When "kty" is "oct":

| Parameter | Description | Info Class |
|---|---|---|
| `k` | Key Value (base64url encoding of octet sequence) | Private |

"alg" member SHOULD also be present to identify algorithm intended to be used with key.

## 7. IANA Considerations (Algorithm Tables)

### 7.1. JWS/JWE Algorithms Registry

See tables in Sections 3.1 and 4.1 above for complete initial registry contents.

### 7.2. Additional Header Parameters (JWE)

| Header Parameter | Description | Usage |
|---|---|---|
| `epk` | Ephemeral Public Key | JWE |
| `apu` | Agreement PartyUInfo | JWE |
| `apv` | Agreement PartyVInfo | JWE |
| `iv` | Initialization Vector | JWE |
| `tag` | Authentication Tag | JWE |
| `p2s` | PBES2 Salt Input | JWE |
| `p2c` | PBES2 Count | JWE |

### 7.3. Compression Algorithms

| Value | Description |
|---|---|
| `DEF` | DEFLATE |

### 7.4. Key Types

| "kty" Value | Description | Implementation Requirements |
|---|---|---|
| EC | Elliptic Curve | Recommended+ |
| RSA | RSA | Required |
| oct | Octet Sequence | Required |

### 7.5. JWK Parameters

| Parameter | Description | Used with "kty" | Info Class |
|---|---|---|---|
| `crv` | Curve | EC | Public |
| `x` | X Coordinate | EC | Public |
| `y` | Y Coordinate | EC | Public |
| `d` | ECC Private Key | EC | Private |
| `n` | Modulus | RSA | Public |
| `e` | Exponent | RSA | Public |
| `d` | Private Exponent | RSA | Private |
| `p` | First Prime Factor | RSA | Private |
| `q` | Second Prime Factor | RSA | Private |
| `dp` | First Factor CRT Exponent | RSA | Private |
| `dq` | Second Factor CRT Exponent | RSA | Private |
| `qi` | First CRT Coefficient | RSA | Private |
| `oth` | Other Primes Info | RSA | Private |
| `k` | Key Value | oct | Private |

### 7.6. Elliptic Curves

| Curve Name | Description | Implementation Requirements |
|---|---|---|
| P-256 | P-256 Curve | Recommended+ |
| P-384 | P-384 Curve | Optional |
| P-521 | P-521 Curve | Optional |

## 8. Security Considerations

All of security issues that are pertinent to any cryptographic application must be addressed by JWS/JWE/JWK agents. Among these issues are protecting user's asymmetric private and symmetric secret keys and employing countermeasures to various attacks.

### 8.1. Cryptographic Agility

Implementers should be aware that cryptographic algorithms become weaker with time. As new cryptanalysis techniques are developed and computing performance improves, work factor to break particular cryptographic algorithm will be reduced. Therefore, implementers and deployments must be prepared for set of algorithms that are supported and used to change over time. Cryptographic algorithm implementations should be modular, allowing new algorithms to be readily inserted.

### 8.2. Key Lifetimes

Many algorithms have associated security considerations related to key lifetimes and/or number of times that key may be used. Those security considerations continue to apply when using those algorithms with JOSE data structures. See NIST SP 800-57 for specific guidance on key lifetimes.

### 8.3. RSAES-PKCS1-v1_5 Security Considerations

While Section 8 of RFC 3447 explicitly calls for people not to adopt RSASSA-PKCS1-v1_5 for new applications and instead requests that people transition to RSASSA-PSS, this specification does include RSASSA-PKCS1-v1_5, for interoperability reasons, because it is commonly implemented.

Keys used with RSAES-PKCS1-v1_5 must follow constraints in Section 7.2 of RFC 3447. Also, keys with **low public key exponent** value, as described in Section 3 of "Twenty Years of Attacks on RSA Cryptosystem", must not be used.

### 8.4. AES GCM Security Considerations

Keys used with AES GCM must follow constraints in Section 8.3 of NIST SP 800-38D: "total number of invocations of authenticated encryption function shall not exceed 2^32, including all IV lengths and all instances of authenticated encryption function with given key." In accordance with this rule, AES GCM MUST NOT be used with same key value more than 2^32 times.

IV value MUST NOT ever be used multiple times with same AES GCM key. One way to prevent this is to store counter with key and increment it with every use. Counter can also be used to prevent exceeding 2^32 limit above.

This security consideration does not apply to composite AES-CBC HMAC SHA-2 or AES Key Wrap algorithms.

### 8.5. Unsecured JWS Security Considerations

Unsecured JWSs (JWSs that use "alg" value "none") provide no integrity protection. Thus, they must only be used in contexts in which payload is secured by means other than digital signature or MAC value, or they need not be secured.

Example means of preventing accepting Unsecured JWSs by default is for "verify" method of hypothetical JWS software library to have Boolean "acceptUnsecured" parameter that indicates "none" is acceptable "alg" value. As another example, "verify" method may take list of algorithms that are acceptable to application.

**Global-level acceptance is dangerous.** Example: suppose application accepts JWSs over two channels, (1) HTTP and (2) HTTPS with client authentication. It requires JWS Signature on objects received over HTTP, but accepts Unsecured JWSs over HTTPS. If application were to globally indicate that "none" is acceptable, then attacker could provide Unsecured JWS over HTTP and still have that object successfully validate. Instead, application needs to indicate acceptance of "none" for each object received over HTTPS, but not for each object received over HTTP.

### 8.6. Denial-of-Service Attacks

Receiving agents that validate signatures and sending agents that encrypt messages need to be cautious of cryptographic processing usage when validating signatures and encrypting messages using keys larger than those mandated in this specification. Attacker could supply content using keys that would result in excessive cryptographic processing. Implementations should set and enforce upper limits on key sizes they accept. Section 5.6.1 of NIST SP 800-57 contains statements on largest approved key sizes that may be applicable.

### 8.7. Reusing Key Material when Encrypting Keys

It is NOT RECOMMENDED to reuse same entire set of key material (Key Encryption Key, Content Encryption Key, Initialization Vector, etc.) to encrypt multiple JWK or JWK Set objects, or to encrypt same JWK or JWK Set object multiple times. One suggestion for preventing reuse is to always generate at least one new piece of key material for each encryption operation (e.g., new Content Encryption Key, new IV, and/or new PBES2 Salt).

### 8.8. Password Considerations

Passwords are vulnerable to several attacks. High-entropy password has greater resistance to dictionary attacks.

Ideal password is one that is as large as (or larger than) derived key length. However, passwords larger than certain algorithm-specific size are first hashed, which reduces attacker's effective search space to length of hash algorithm.

Recommended password lengths:

- "PBES2-HS256+A128KW": no shorter than 16 octets and no longer than 128 octets
- "PBES2-HS512+A256KW": no shorter than 32 octets and no longer than 128 octets

These algorithms can still be susceptible to dictionary-based attacks if iteration count is too small; this is of particular concern if these algorithms are used to protect data that attacker can have indefinite number of attempts to circumvent (e.g., protected data stored on file system).

### 8.9. Key Entropy and Random Values

See JWS Section 10.1.

### 8.10. Differences between Digital Signatures and MACs

See JWS Section 10.5.

### 8.11. Using Matching Algorithm Strengths

See JWE Section 11.3.

### 8.12. Adaptive Chosen-Ciphertext Attacks

See JWE Section 11.4.

### 8.13. Timing Attacks

See JWS Section 10.9 and JWE Section 11.5.

### 8.14. RSA Private Key Representations and Blinding

See JWK Section 9.3.
