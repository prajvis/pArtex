# RFC 8725 — JSON Web Token Best Current Practices (Security-Focused Extract)

> Full specification: RFC 8725 (https://www.rfc-editor.org/rfc/rfc8725)
> Sections included: All (small RFC, copied as-is with header)
> Sections omitted: None

## Abstract

JSON Web Tokens, also known as JWTs, are URL-safe JSON-based security
Tokens that contain set of claims that can be signed and/or encrypted.
JWTs are being widely used and deployed as simple security token
Format in numerous protocols and applications, both in area of
Digital identity and in other application areas. This Best Current
Practices document updates RFC 7519 to provide actionable guidance
Leading to secure implementation and deployment of JWTs.

## 1. Introduction

JSON Web Tokens, also known as JWTs [RFC7519], are URL-safe JSON-based security tokens
That contain set of claims that can be signed and/or encrypted.
JWT specification has seen rapid adoption because it encapsulates
Security-relevant information in one easy-to-protect location, and because
It is easy to implement using widely available tools.

Since JWT specification was published, there have been several widely published
Attacks on implementations and deployments.
Such attacks are result of under-specified security mechanisms, as well as incomplete
Implementations and incorrect usage by applications.

Goal of this document is to facilitate secure implementation and deployment of JWTs.

### 1.1. Target Audience

Intended audiences of this document are:

- Implementers of JWT libraries (and JWS and JWE libraries used by those libraries),
- Implementers of code that uses such libraries, and
- Developers of specifications that rely on JWTs, both inside and outside IETF.

## 2. Threats and Vulnerabilities

### 2.1. Weak Signatures and Insufficient Signature Validation

Signed JSON Web Tokens carry explicit indication of signing algorithm,
In form of "alg" Header Parameter, to facilitate cryptographic agility.
This, in conjunction with design flaws in some libraries and applications,
Has led to several attacks:

- algorithm can be changed to "none" by attacker, and some libraries would trust
 This value and "validate" JWT without checking any signature.
- "RS256" (RSA, 2048 bit) parameter value can be changed into
 "HS256" (HMAC, SHA-256), and some libraries
 Would try to validate signature using HMAC-SHA256 and using RSA public key as HMAC shared secret (see [McLean] and [CVE-2015-9235]).

For mitigations, see Sections 3.1 and 3.2.

### 2.2. Weak Symmetric Keys

Some applications use keyed Message Authentication Code (MAC) algorithm, such as
"HS256", to sign tokens but supply weak symmetric key with
Insufficient entropy (such as human-memorable password). Such keys
Are vulnerable to offline brute-force or dictionary attacks once attacker gets hold of such token.

For mitigations, see Section 3.5.

### 2.3. Incorrect Composition of Encryption and Signature

Some libraries that decrypt JWE-encrypted JWT to obtain JWS-signed object
Do not always validate internal signature.

For mitigations, see Section 3.3.

### 2.4. Plaintext Leakage through Analysis of Ciphertext Length

Many encryption algorithms leak information about length of plaintext.
This problem is exacerbated when plaintext is initially compressed, because
Length of compressed plaintext depends not only on length of original plaintext but also on its content. Compression attacks are particularly
Powerful when there is attacker-controlled data in same compression space as
Secret data, which is case for some attacks on HTTPS.

For mitigations, see Section 3.6.

### 2.5. Insecure Use of Elliptic Curve Encryption

Several JOSE libraries fail to validate their inputs correctly
When performing elliptic curve key agreement ("ECDH-ES" algorithm).
Attacker that can send JWEs of its choosing that use invalid curve points and
Observe cleartext outputs resulting from decryption with invalid curve points
Can use this vulnerability to recover recipient's private key.

For mitigations, see Section 3.4.

### 2.6. Multiplicity of JSON Encodings

Previous versions of JSON format allowed several different character
Encodings: UTF-8, UTF-16, and UTF-32. This ambiguity may result in JWT being
Misinterpreted by its recipient. This, in turn, could be used by malicious sender
To bypass recipient's validation checks.

For mitigations, see Section 3.7.

### 2.7. Substitution Attacks

There are attacks in which one recipient will be given JWT that was intended for it
And will attempt to use it at different recipient for which that JWT was not intended.
If such situations are not caught, this can result in
Attacker gaining access to resources that it is not entitled to access.

For mitigations, see Sections 3.8 and 3.9.

### 2.8. Cross-JWT Confusion

As JWTs are being used by more different protocols in diverse application areas,
It becomes increasingly important to prevent cases of JWT tokens that have been
Issued for one purpose being subverted and used for another.
If JWT could be used in application context in which it could be
Confused with other kinds of JWTs,
Then mitigations MUST be employed to prevent these substitution attacks.

For mitigations, see Sections 3.8, 3.9, 3.11, and 3.12.

### 2.9. Indirect Attacks on Server

Various JWT claims are used by recipient to perform lookup operations,
Such as database and LDAP searches. Others include URLs that are similarly
Looked up by server. Any of these claims can be used by
Attacker as vectors for injection attacks or server-side request forgery (SSRF) attacks.

For mitigations, see Section 3.10.

## 3. Best Practices

### 3.1. Perform Algorithm Verification

Libraries MUST enable caller to specify supported set of algorithms and
MUST NOT use any other algorithms when performing cryptographic operations.
Library MUST ensure that "alg" or "enc" header specifies same algorithm
That is used for cryptographic operation.
Moreover, each key MUST be used with exactly one algorithm,
And this MUST be checked when cryptographic operation is performed.

### 3.2. Use Appropriate Algorithms

Applications MUST only allow use of cryptographically current algorithms
That meet security requirements of application.
This set will vary over time as new algorithms are introduced
And existing algorithms are deprecated due to discovered cryptographic weaknesses.
Applications MUST therefore be designed to enable cryptographic agility.

"none" algorithm should only be used when JWT is cryptographically
Protected by other means.
JWT libraries SHOULD NOT generate JWTs using "none" unless
Explicitly requested to do so by caller.
Similarly, JWT libraries SHOULD NOT consume JWTs using "none"
Unless explicitly requested by caller.

Applications SHOULD follow these algorithm-specific recommendations:

- Avoid all RSA-PKCS1 v1.5 encryption algorithms, preferring RSAES-OAEP.
- ECDSA signatures require unique random value for every message that is signed.
 If even few bits of random value are predictable across multiple messages,
 Then security of signature scheme may be compromised. In worst case,
 Private key may be recoverable by attacker. JWT libraries SHOULD implement
 ECDSA using deterministic approach defined in [RFC6979].

### 3.3. Validate All Cryptographic Operations

All cryptographic operations used in JWT MUST be validated and entire JWT
MUST be rejected if any of them fail to validate.
This is true not only of JWTs with single set of Header Parameters
But also for Nested JWTs in which both outer and inner operations MUST be validated
Using keys and algorithms supplied by application.

### 3.4. Validate Cryptographic Inputs

Some cryptographic operations, such as Elliptic Curve Diffie-Hellman key agreement
("ECDH-ES"), take inputs that may contain invalid values. This includes points not on
Specified elliptic curve or other invalid points.
JWS/JWE library itself must validate these inputs before using them,
Or it must use underlying cryptographic libraries that do so (or both!).

For NIST prime-order curves P-256, P-384, and P-521, validation MUST
Be performed according to Section 5.6.2.3.4 (ECC Partial Public-Key Validation
Routine) of [nist-sp-800-56a-r3].

### 3.5. Ensure Cryptographic Keys Have Sufficient Entropy

Key Entropy and Random Values advice in Section 10.1 of [RFC7515] and Password Considerations in Section 8.8 of [RFC7518] MUST be followed.
In particular, human-memorizable passwords MUST NOT be directly used
As key to keyed-MAC algorithm such as "HS256".
Moreover, passwords should only be used to perform key encryption,
Than content encryption. Note that even when used for key encryption, password-based
Encryption is still subject to brute-force attacks.

### 3.6. Avoid Compression of Encryption Inputs

Compression of data SHOULD NOT be done before encryption, because
Such compressed data often reveals information about plaintext.

### 3.7. Use UTF-8

[RFC7515], [RFC7516], and [RFC7519] all specify that UTF-8 be used for encoding
And decoding JSON used in Header Parameters and JWT Claims Sets.
Implementations and applications MUST do this and not use or admit use of
Other Unicode encodings for these purposes.

### 3.8. Validate Issuer and Subject

When JWT contains "iss" (issuer) claim, application MUST validate that
Cryptographic keys used for cryptographic operations in JWT belong
To issuer. If they do not, application MUST reject JWT.

Similarly, when JWT contains "sub" (subject) claim, application MUST
Validate that subject value corresponds to valid subject and/or
Issuer-subject pair at application. If issuer, subject, or pair are
Invalid, application MUST reject JWT.

### 3.9. Use and Validate Audience

If same issuer can issue JWTs that are intended for use by more
Than one relying party or application,
JWT MUST contain "aud" (audience) claim that can be used
To determine whether JWT is being used by intended party or was
Substituted by attacker at unintended party.

Relying party or application MUST validate audience value,
And if audience value is not present or not associated with recipient,
It MUST reject JWT.

### 3.10. Do Not Trust Received Claims

"kid" (key ID) header is used by relying application to
Perform key lookup. Applications should ensure that this does not create
SQL or LDAP injection vulnerabilities by validating and/or sanitizing received value.

Similarly, blindly following "jku" (JWK set URL) or "x5u" (X.509 URL) header,
Which may contain arbitrary URL, could result in server-side request forgery
(SSRF) attacks. Applications SHOULD protect against such attacks, e.g., by matching
URL to whitelist of allowed locations and ensuring no cookies are sent in GET request.

### 3.11. Use Explicit Typing

Sometimes, one kind of JWT can be confused for another. If particular
Kind of JWT is subject to such confusion, that JWT can include explicit
JWT type value, and validation rules can specify checking type.
Explicit JWT typing is accomplished by using "typ" Header Parameter.

Per definition of "typ" in Section 4.1.9 of [RFC7515],
It is RECOMMENDED that "application/" prefix be omitted from "typ" value.
When explicit typing is employed for JWT, it is RECOMMENDED
That media type name of format "application/example+jwt" be used,
Where "example" is replaced by identifier for specific kind of JWT.

When applying explicit typing to Nested JWT, "typ" Header Parameter
Containing explicit type value MUST be present in inner JWT of Nested JWT (JWT whose payload is JWT Claims Set).

Explicit typing is RECOMMENDED for new uses of JWTs.

### 3.12. Use Mutually Exclusive Validation Rules for Different Kinds of JWTs

Each application of JWTs defines profile specifying required and optional
JWT claims and validation rules associated with them.
If more than one kind of JWT can be issued by same issuer,
Validation rules for those JWTs MUST be written so they are
Mutually exclusive, rejecting JWTs of wrong kind.

To prevent substitution of JWTs from one context into another,
Application developers may employ several strategies:

- Use explicit typing for different kinds of JWTs.
- Use different sets of required claims or different required claim values.
- Use different sets of required Header Parameters or different required Header Parameter values.
- Use different keys for different kinds of JWTs.
- Use different "aud" values for different uses of JWTs from same issuer.
- Use different issuers for different kinds of JWTs.

For new JWT applications, use of explicit typing is RECOMMENDED.

## 4. Security Considerations

This entire document is about security considerations when
Implementing and deploying JSON Web Tokens.
