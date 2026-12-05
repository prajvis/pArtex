# RFC 8941 — Structured Field Values for HTTP (Security-Focused Extract)

> Full specification: RFC 8941 (https://www.rfc-editor.org/rfc/rfc8941)
> Sections included: 1 (Introduction), 2 (Defining New Structured Fields), 3 (Structured Data Types), 4 (Working with Structured Fields), 6 (Security Considerations)
> Sections omitted: 5 (IANA Considerations), 7 (References), Appendix (FAQ), Appendix B (Implementation Notes), Acknowledgements

---

## 1. Introduction

Structured Fields define set of data types and associated algorithms intended to make it easier and safer to define and handle HTTP header and trailer fields. It provides common syntax that is more restrictive than traditional HTTP field values.

### 1.1. Intentionally Strict Processing

Structured Fields processing is intentionally strict. If value does not conform to defined grammar exactly, parsing fails entirely than attempting to recover. This design prevents parsing differentials that lead to security vulnerabilities such as request smuggling and cache poisoning.

Key rule: if document implementing structured fields contains parsing failure, entire field is discarded. There is no attempt to recover or use partial data.

---

## 2. Defining New Structured Fields

When defining new HTTP field that uses Structured Fields, specification MUST:

- Reference this document
- Specify whether field is Dictionary, List, or Item
- Define semantics of field value and its members
- Specify error handling behavior for field

Structured field value SHOULD NOT be used as replacement for existing field definition unless new field has different name.

---

## 3. Structured Data Types

### 3.1. Lists

Ordered array of zero or more members, each of which is Item or Inner List.

```
sf-list       = list-member *( OWS "," OWS list-member )
list-member   = sf-item / inner-list
```

Empty List is represented by not sending header field at all (empty string is parsing error).

#### 3.1.1. Inner Lists

List that is itself member of List:

```
inner-list    = "(" *SP [ sf-item *( SP sf-item ) *SP ] ")" parameters
```

#### 3.1.2. Parameters

Ordered map of key-value pairs associated with Item or Inner List:

```
parameters    = *( ";" *SP parameter )
parameter     = param-key [ "=" param-value ]
param-key     = key
param-value   = bare-item
key           = ( lcalpha / "*" ) *( lcalpha / DIGIT / "_" / "-" / "." / "*" )
lcalpha       = %x61-7A  ; a-z
```

### 3.2. Dictionaries

Ordered map of name-value pairs:

```
sf-dictionary  = dict-member *( OWS "," OWS dict-member )
dict-member    = member-key ( parameters / ( "=" member-value ))
member-key     = key
member-value   = sf-item / inner-list
```

If key appears multiple times, last value wins (all entries are retained but only last is used for lookup). This is important for security: implementations MUST handle duplicate keys consistently.

### 3.3. Items

Basic data type in Structured Fields. Item can be one of: Integer, Decimal, String, Token, Byte Sequence, or Boolean, along with optional Parameters.

```
sf-item = bare-item parameters
bare-item = sf-integer / sf-decimal / sf-string / sf-token / sf-binary / sf-boolean
```

#### 3.3.1. Integers

Integers have range of -999,999,999,999,999 to 999,999,999,999,999 (15 digits). This range is chosen to be safely representable in both 64-bit integers and IEEE 754 double-precision floats.

```
sf-integer = ["-"] 1*15DIGIT
```

#### 3.3.2. Decimals

Decimals have up to 12 integer digits and 1-3 fractional digits:

```
sf-decimal = ["-"] 1*12DIGIT "." 1*3DIGIT
```

#### 3.3.3. Strings

Strings are sequences of visible ASCII characters (no control characters):

```
sf-string = DQUOTE *chr DQUOTE
chr       = unescaped / escaped
unescaped = %x20-21 / %x23-5B / %x5D-7E   ; visible ASCII except " and \
escaped   = "\" ( DQUOTE / "\" )
```

Important: only `"` and `\` may be escaped. Strings MUST NOT contain characters outside range 0x20-0x7E. This restriction prevents injection of control characters.

#### 3.3.4. Tokens

Tokens represent identifiers:

```
sf-token = ( ALPHA / "*" ) *( tchar / ":" / "/" )
```

#### 3.3.5. Byte Sequences

Binary content, base64-encoded:

```
sf-binary = ":" *(base64) ":"
base64    = ALPHA / DIGIT / "+" / "/" / "="
```

#### 3.3.6. Booleans

```
sf-boolean = "?" boolean
boolean    = "0" / "1"
```

---

## 4. Working with Structured Fields in HTTP

### 4.1. Serializing Structured Fields

Serialization is process of converting structured field value from its data model into textual representation.

Key serialization rules:
- Each serializer function takes specific data type and returns ASCII string or raises error
- If serialization fails (e.g., value out of range), entire field MUST NOT be sent
- Serialization produces canonical form; different inputs MAY produce same output

### 4.2. Parsing Structured Fields

Parsing converts textual representation into structured data model.

**Critical error handling rule:** If parsing fails at any point, entire field value MUST be discarded. There is no error recovery or partial parsing.

Parsing algorithm:
1. Discard any leading SP characters from input_string
2. Parse based on declared type (List, Dictionary, or Item)
3. Discard any leading SP characters from input_string
4. If input_string is not empty, parsing FAILS

Key parsing subroutines:

#### 4.2.1. Parsing List

1. Parse first member (Item or Inner List)
2. While there is more input: expect OWS, comma, OWS, then parse next member
3. If trailing comma exists without subsequent member, FAIL

#### 4.2.2. Parsing Dictionary

1. Parse first member-key, optionally "=" and member-value (default: Boolean true)
2. Parse parameters
3. While there is more input: expect OWS, comma, OWS, then parse next member
4. If trailing comma exists without subsequent member, FAIL

#### 4.2.3. Parsing Item

1. Parse bare-item
2. Parse parameters

#### 4.2.4. Parsing Integer or Decimal

1. If first character is "-", record sign as negative, consume it
2. If first character is not DIGIT, FAIL
3. Collect up to 15 digits; if "." is encountered, switch to decimal parsing
4. For decimals: up to 12 digits before ".", 1-3 after
5. If number of digits exceeds limits, FAIL
6. Convert to numeric value

#### 4.2.5. Parsing String

1. Expect opening DQUOTE; if absent, FAIL
2. Process characters: unescaped visible ASCII or escaped \\ or \"
3. If any character is outside 0x20-0x7E (other than as part of escape), FAIL
4. Expect closing DQUOTE; if absent, FAIL

#### 4.2.6. Parsing Token

1. First character must be ALPHA or "*"
2. Subsequent characters: tchar, ":", or "/"
3. Consume until non-matching character

#### 4.2.7. Parsing Byte Sequence

1. Expect opening ":"
2. Collect base64 characters
3. Expect closing ":"
4. Decode base64; if decoding fails, FAIL

#### 4.2.8. Parsing Boolean

1. Expect "?"
2. Next character must be "0" or "1"; otherwise FAIL

---

## 6. Security Considerations

Structured fields are designed to be parsed and serialized in strict and deterministic way. Because ambiguous or loosely-specified field value syntax has been root cause of many HTTP security vulnerabilities (including request smuggling, response splitting, and cache poisoning), structured fields intentionally provide no room for variation in parsing.

Key security properties:
- **Strict parsing with total failure**: If any portion of structured field value cannot be parsed, entire value is discarded. This prevents attackers from exploiting parser differentials between HTTP implementations.
- **No control characters in strings**: Strings cannot contain characters below 0x20 or above 0x7E, preventing injection of CR, LF, NUL, and other control characters.
- **Canonical serialization**: serialization algorithm produces single canonical form, reducing serialization differentials.
- **Bounded numeric ranges**: Integer and decimal ranges are bounded to values safely representable in common programming types, preventing overflow attacks.
- **No ambiguous escaping**: Only `\` and `"` can be escaped in strings, preventing confusion about escape semantics.

**Differential parsing risk:** Despite these protections, if implementation does not strictly follow parsing algorithm (e.g., by being lenient about certain syntax violations), it could produce different interpretation than strict parser. This differential can be exploited in same way as traditional HTTP parsing differentials. Therefore, implementations MUST follow parsing algorithm exactly as specified.

Structured fields do not address security issues in semantics of field values themselves. Applications MUST still validate that parsed values are within expected ranges and semantically correct.
