# CBC Padding Oracle Attack for JSON Token Forgery

## Overview

When web application issues encrypted-but-not-signed authentication tokens using AES-CBC and returns distinguishable error responses for invalid padding versus invalid JSON, attacker can exploit padding oracle to forge arbitrary ciphertext blocks. By chaining oracle with CBC block manipulation and JSON's duplicate-key semantics, attacker can inject privileged claim (e.g., `"user":"admin"`) into token without knowing encryption key. Attack is particularly effective against Node.js applications using deprecated `crypto.createCipher` API, which derives deterministic IV from key.

## Indicators of Vulnerability

- Authentication tokens are ciphertext (hex or base64) without visible HMAC or signature component
- Modifying single byte in token produces different error from modifying different byte: one error indicates bad decryption/padding, another indicates bad JSON — oracle is present
- Application is built with Node.js and uses deprecated `crypto.createCipher` (deterministic IV)
- Tokens are AES-CBC encrypted than AES-GCM or other AEAD schemes
- application accepts JSON with duplicate keys (Node.js `JSON.parse` keeps last value for duplicate keys)
- No HMAC or digital signature covers token ciphertext

## Exploitation Methodology

### Step 1: Obtain baseline token for low-privilege account

Request anonymous or low-privilege token from application:

```http
GET / HTTP/1.1
Host: target.example.com
```

Server returns token. Note plaintext structure it corresponds to (if visible in response or through enumeration):

```
Token decrypts to: {"time":1574477443310,"user":"anonymous"}
```

### Step 2: Identify padding oracle

Test for distinguishable error responses by modifying individual ciphertext bytes:

```bash
# Flip the last byte of the ciphertext block:
# Error type A (e.g., "bad decrypt", 500 Internal Server Error) → invalid padding → oracle feedback
# Error type B (e.g., JSON parse error, 400 Bad Request) → valid padding, invalid plaintext → oracle feedback

# The oracle exists if these two error conditions produce DIFFERENT observable responses.
```

### Step 3: Use padding oracle to compute intermediate values

For each target plaintext block (processed right to left):

1. Set rightmost ciphertext block to random bytes
2. For each byte position (right to left within block), iterate all 256 possible byte values
3. When server returns "valid padding" instead of "invalid padding," padding oracle reveals intermediate byte value
4. XOR intermediate value with PKCS#7 padding byte to recover intermediate plaintext value

```javascript
// Conceptual oracle loop for one block (16 bytes):
// intermediate[i] = oracle_byte XOR padding_byte
// desired_ciphertext[i] = intermediate[i] XOR desired_plaintext[i]
```

### Step 4: Handle fixed-IV problem (crypto.createCipher)

`crypto.createCipher` derives IV deterministically from encryption key, so IV is unknown to attacker. Workaround:

1. Prepend **first 32 bytes** (2 blocks) of known-plaintext anonymous token to forged ciphertext
2. These two blocks decrypt correctly using fixed IV, producing original prefix
3. Third block becomes 16 bytes of random-looking junk (because IV for that block is attacker-controlled previous ciphertext block)

Target plaintext suffix to forge:
```
","user":"admin"}
```

Result after prepending known prefix blocks:
```
{"time":1574477443310,"user":"an<16 RANDOM BYTES>","user":"admin"}
                                 ^--- junk here ---^
```

### Step 5: Retry until junk bytes produce valid JSON

16 random junk bytes must not contain `"`, `\`, or control characters (which would break JSON parsing). Probability per attempt is approximately 10%. Re-roll by choosing different random starting ciphertext block.

```javascript
// ~10 attempts needed on average
const TARGET_SUFFIX = '","user":"admin"}';
// Prepend first 32 bytes of anonymous token (2 AES blocks = known prefix)
// Append padding oracle-generated ciphertext blocks for TARGET_SUFFIX
// Retry with different random seed if JSON.parse fails on the plaintext
```

### Step 6: Submit forged token

```http
GET /privileged-resource?token=<forged_hex_token> HTTP/1.1
Host: target.example.com
# OR via cookie:
Cookie: session=<forged_hex_token>
```

`JSON.parse` encounters: `{"time":...,"user":"an<junk>","user":"admin"}`

Duplicate key behavior: parser keeps last `user` value → `"admin"` → access granted.

## Example Requests and Responses

**Oracle probe — invalid padding:**

```http
GET /api/v1/resource?token=dbd53ef0...XX HTTP/1.1
Host: target.example.com

HTTP/1.1 500 Internal Server Error
# Body: "bad decrypt" or equivalent
# This means the modified byte caused invalid PKCS#7 padding
```

**Oracle probe — valid padding, invalid JSON:**

```http
GET /api/v1/resource?token=dbd53ef0...YY HTTP/1.1
Host: target.example.com

HTTP/1.1 400 Bad Request
# Body: "SyntaxError: Unexpected token" or equivalent JSON parse error
# This means PKCS#7 padding was valid but the decrypted bytes are not valid JSON
# The oracle fires: the previous ciphertext block controls the padding
```

**Forged admin token submission:**

```http
GET /flag?token=<forged_hex_token> HTTP/1.1
Host: target.example.com

HTTP/1.1 200 OK
# JSON.parse sees {"time":1574477443310,"user":"an<junk>","user":"admin"}
# Duplicate key: last value wins → user = "admin"
# Access granted to privileged resource
```

## Validation and Impact Demonstration

**CONFIRM:** Modify one byte in middle of valid token. Observe whether error differs from modifying byte in last block. If last-block modification produces "bad decrypt" and middle-block modification produces "JSON parse error," oracle is confirmed.

**EXPLOIT:**
1. Use oracle to derive intermediate values for each desired plaintext block
2. Compute correct preceding ciphertext blocks via XOR
3. Prepend anonymous token prefix, append oracle-derived blocks
4. Submit and verify privileged access is granted

**POC progression:**
1. Obtain anonymous token: `dbd53ef0...` → decrypts to `{"time":1574477443310,"user":"anonymous"}`
2. Run padding oracle against suffix `","user":"admin"}` (~4096 HTTP requests per block)
3. Prepend first 32 bytes of anonymous token
4. Submit forged token → `{"time":...,"user":"an<valid junk>","user":"admin"}`
5. `JSON.parse` resolves `user` to `admin` → privileged response returned

## Key Takeaways

- Encrypted-but-not-signed tokens are malleable. Authentication encryption (AES-GCM) or encrypt-then-MAC prevents ciphertext manipulation entirely — forged ciphertext will fail authentication tag check before any decryption occurs.
- `crypto.createCipher` (Node.js) is deprecated precisely because its deterministic IV derivation is cryptographically dangerous. Always use `crypto.createCipheriv` with randomly generated 16-byte IV prepended to ciphertext.
- JSON duplicate-key behavior (`JSON.parse` keeping last value) is language-defined and consistent across standard Node.js environments — it is not browser quirk. This makes junk-block bypass reliable once valid JSON structure is achieved.
- attack requires approximately 4096 HTTP requests per 16-byte block (256 byte values × 16 positions). For short suffix like `","user":"admin"}` (one block), total is roughly 4000–5000 requests.
- Severity: **P1** (authentication bypass / privilege escalation) — attack yields forged admin token without any key material.
