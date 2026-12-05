# RFC 7638 — JSON Web Key (JWK) Thumbprint (Security-Focused Extract)

> Full specification: RFC 7638 (https://www.rfc-editor.org/rfc/rfc7638)
> Sections included: All (small RFC, copied as-is with header)
> Sections omitted: None

## Abstract

This specification defines method for computing hash value over JSON Web Key (JWK). It defines which fields in JWK are used in hash computation, method of creating canonical form for those
Fields, and how to convert resulting Unicode string into byte
Sequence to be hashed. Resulting hash value can be used for
Identifying or selecting key represented by JWK that is subject of thumbprint.

## 1. Introduction

This specification defines method for computing hash value
(a.k.a. Digest) over JSON Web Key (JWK) [JWK]. It defines which
Fields in JWK are used in hash computation, method of
Creating canonical form for those fields, and how to convert resulting Unicode string into byte sequence to be hashed. Resulting hash value can be used for identifying or selecting key
Represented by JWK that is subject of thumbprint, for
Instance, by using base64url-encoded JWK Thumbprint value as "kid" (key ID) value.

### 1.1. Notational Conventions

Key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in
"Key words for use in RFCs to Indicate Requirement Levels" [RFC2119].

## 2. Terminology

This specification uses same terminology as "JSON Web Key
(JWK)" [JWK], "JSON Web Signature (JWS)" [JWS], and "JSON Web
Algorithms (JWA)" [JWA] specifications.

JWK Thumbprint: digest value for JWK.

## 3. JSON Web Key (JWK) Thumbprint

Thumbprint of JSON Web Key (JWK) is computed as follows:

1. Construct JSON object [RFC7159] containing only required
 Members of JWK representing key and with no whitespace or
 Line breaks before or after any syntactic elements and with required members ordered lexicographically by Unicode
 [UNICODE] code points of member names. (This JSON object is
 Itself legal JWK representation of key.)

2. Hash octets of UTF-8 representation of this JSON object
 With cryptographic hash function H. For example, SHA-256 [SHS]
 May be used as H.

Resulting value is JWK Thumbprint with H of JWK.

### 3.1. Example JWK Thumbprint Computation

This section demonstrates JWK Thumbprint computation for JWK
Below (with long line broken for display purposes only):

 {
 "kty": "RSA",
 "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAt
 VT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6
 4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FD
 W2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9
 1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINH
 AQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
 "e": "AQAB",
 "alg": "RS256",
 "kid": "2011-04-29"
 }

Required members for RSA public key are: "e", "kty", "n"

Their lexicographic order is: "e", "kty", "n"

JSON object constructed as intermediate step is:

 {"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2
 AiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCi
 FV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65Y
 GjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n
 91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_x
 BniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}

Using SHA-256 as H, base64url encoding of JWK SHA-256
Thumbprint value is:

 NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs

### 3.2. JWK Members Used in Thumbprint Computation

Only required members of key's representation are used when
Computing its JWK Thumbprint value.

Required members for elliptic curve public key (P-256, P-384, P-521),
In lexicographic order, are: "crv", "kty", "x", "y"

Required members for RSA public key, in lexicographic order,
Are: "e", "kty", "n"

Required members for symmetric key, in lexicographic order,
Are: "k", "kty"

As other "kty" (key type) values are defined, specifications
Defining them should be similarly consulted to determine which
Members, in addition to "kty", are required.

#### 3.2.1. JWK Thumbprint of Private Key

JWK Thumbprint of JWK representing private key is computed as
JWK Thumbprint of JWK representing corresponding public
Key. This has intentional benefit that same JWK Thumbprint
Value can be computed both by parties using either public or
Private key.

#### 3.2.2. Why Not Include Optional Members?

Optional members of JWKs are intentionally not included in JWK
Thumbprint computation so that their absence or presence in JWK
Does not alter resulting value. JWK Thumbprint value is digest of members required to represent key as JWK -- not
Of additional data that may also accompany key.

### 3.3. Order and Representation of Members in Hash Input

Required members in input to hash function are ordered
Lexicographically by Unicode code points of member names.

Characters in member names and member values MUST be represented
Without being escaped. This means that thumbprints of JWKs that
Require such characters are not defined by this specification.

If JWK key type uses members whose values are themselves JSON
Objects, then members of those objects MUST likewise be
Lexicographically ordered.

If JWK key type uses members whose values are JSON numbers, and
If those numbers are integers, then they MUST be represented as JSON number without including fraction part or exponent part.

### 3.4. Selection of Hash Function

Specific hash function must be chosen by application to compute
Hash value. SHA-256 is good default choice at time of this
Writing, but hash function of choice can be expected to change
Over time as cryptographic landscape evolves.

### 3.5. JWK Thumbprints of Keys Not in JWK Format

Key need not be in JWK format to create JWK Thumbprint of it.
Only prerequisites are that JWK representation of key be
Defined and party creating JWK Thumbprint be in possession of
Necessary key material.

## 4. Practical JSON and Unicode Considerations

Implementations will almost use functionality provided by
Platform's JSON support when parsing JWK and emitting JSON object used as hash input. JSON.stringify() cannot be counted
On to lexicographically sort members of JSON objects, so different
Code is likely to be needed to perform sorting.

Use of escaped characters in JWKs for which JWK Thumbprints will be
Computed should be avoided. Use of escaped characters in hash
Input JWKs derived from these original JWKs is prohibited.

## 5. Relationship to Digests of X.509 Values

JWK Thumbprint values are computed on JWK members required to
Represent key, than all members of JWK that key is
Represented in. Thus, they are more analogous to applications that
Use digests of X.509 Subject Public Key Info (SPKI) values than to
Applications that use digests of complete certificate values.

## 7. Security Considerations

JSON Security Considerations and Unicode Comparison Security
Considerations described in Sections 10.12 and 10.13 of "JSON Web
Signature (JWS)" [JWS] also apply to this specification.

Some implementations may produce incorrect results if esoteric or
Escaped characters are used in member names. Security
Implications of this appear to be limited for JWK Thumbprints of
Public keys, because while it may result in implementations failing
To identify intended key, it should not leak information. Information in public key is already public in nature, by definition.

Hash of symmetric key has potential to leak information about
Key value. Thus, JWK Thumbprint of symmetric key should
Typically be concealed from parties not in possession of symmetric key, unless cryptographic hash used, such as SHA-256,
Is known to provide sufficient protection against disclosure of key value.

JWK Thumbprint will only uniquely identify particular key if single unambiguous JWK representation for that key is defined and
Used when computing JWK Thumbprint. For example, if RSA key
Were to use "e":"AAEAAQ" (representing [0, 1, 0, 1]) than specified correct representation of "e":"AQAB" (representing [1, 0, 1]),
Then different thumbprint value would be produced for what could be
Effectively same key. Thus, JWK Thumbprint values can only be
Relied upon to be unique for given key if implementation also
Validates that correct representation of key is used.

Even more insidious is that attacker may supply key that is transformation of legal key to have it appear to be different key. For instance, if legitimate RSA key uses modulus
Value N and attacker supplies key with modulus 3*N, modified
Key would still work about 1/3 of time, but would appear to be different key. Thus, while thumbprint values are valuable for
Identifying legitimate keys, comparing thumbprint values is not reliable means of excluding (blacklisting) use of particular keys
(or transformations thereof).
