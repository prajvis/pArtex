# RFC 3986 — URI Generic Syntax (Security-Focused Extract)

> Full spec: https://www.rfc-editor.org/rfc/rfc3986

## 2. Characters

### 2.1. Percent-Encoding

 Pct-encoded = "%" HEXDIG HEXDIG

Hex case (A-F vs a-f) equivalent. URIs differing only in hex case are equivalent.

### 2.2. Reserved Characters

 Reserved = gen-delims / sub-delims
 Gen-delims = ":" / "/" / "?" / "#" / "[" / "]" / "@"
 Sub-delims = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="

URIs differing by replacement of reserved char w/ pct-encoded octet are **not equivalent**.

### 2.3. Unreserved Characters

 Unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"

Replacement of unreserved w/ pct-encoded US-ASCII = **equivalent**.

### 2.4. When to Encode or Decode

Must not pct-encode/decode same string twice.

## 3. Syntax Components

 URI = scheme ":" hier-part [ "?" query ] [ "#" fragment ]

 Foo://example.com:8042/over/there?name=ferret#nose
 \_/ \______________/\_________/ \_________/ \__/
  |        |              |           |        |
 scheme authority         path       query   fragment

### 3.1. Scheme

 Scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )

Case-insensitive; canonical lowercase.

### 3.2. Authority

 Authority = [ userinfo "@" ] host [ ":" port ]

Preceded by `//`, terminated by `/`, `?`, `#`, or end.

#### 3.2.1. User Information

 Userinfo = *( unreserved / pct-encoded / sub-delims / ":" )

`user:password` format deprecated. Userinfo craftable to look like trusted domain (Section 7.6).

#### 3.2.2. Host

 Host = IP-literal / IPv4address / reg-name
 IP-literal = "[" ( IPv6address / IPvFuture ) "]"
 IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet
 Reg-name = *( unreserved / pct-encoded / sub-delims )

Host case-insensitive.

#### 3.2.3. Port

 Port = *DIGIT

Omit port + `:` if empty or scheme default.

### 3.3. Path

 Segment = *pchar
 Pchar = unreserved / pct-encoded / sub-delims / ":" / "@"

Dot-segments (`.` and `..`) for relative reference — removed during resolution (Section 5.2).

### 3.4. Query

 Query = *( pchar / "/" / "?" )

### 3.5. Fragment

Separated from rest of URI before dereference; processed solely by user agent.

## 4. Usage

### 4.2. Relative Reference

Starting w/ 2 slashes = **network-path reference**. Single slash = **absolute-path**. No slash = **relative-path**.

## 5.2. Relative Resolution

### 5.2.2. Transform References

```
If defined(R.scheme) then T = R components
Else if defined(R.authority) then T.authority = R.authority, T.path = remove_dot_segments(R.path)
Else if R.path empty: T.path = Base.path, T.query = R.query or Base.query
     else T.path = merge(Base.path, R.path) then remove_dot_segments; T.authority = Base.authority
T.scheme = Base.scheme
T.fragment = R.fragment
```

### 5.2.4. Remove Dot Segments

```
Input: /a/b/c/./../../g
Result: /a/g
```

`..` cannot change authority. Excess `..` removed: `"../../../../g" = "http://a/g"`.

## 6. Normalization and Comparison

- **Case**: scheme + host lowercase; hex uppercase
- **Percent-Encoding**: decode pct-encoded unreserved chars
- **Path**: remove dot-segments

## 7. Security Considerations

### 7.2. Malicious Construction

Apps must prevent dereference of URI w/ TCP port in well-known range unless protocol compatible. URI w/ pct-encoded octets matching delimiters (e.g., CR/LF) must not decode before transmission.

### 7.3. Back-End Transcoding

Split URI into components before decoding. Security checks after decoding. `%00` may need rejection.

### 7.4. Rare IP Address Formats

Platform routines accept:
- Dotted three numbers (last = 16-bit)
- Dotted two numbers (last = 24-bit)
- Single number (32-bit)
- Mixed radix (decimal, octal `0`-prefix, hex `0x`-prefix)

Convert to numeric form for filtering.

### 7.5. Sensitive Information

Don't put credentials in URI — stored in clear-text bookmarks, logged by intermediaries.

### 7.6. Semantic Attacks

```
Ftp://cnn.example.com&story=breaking_news@10.0.0.1/top_story.htm
```

User assumes host is `cnn.example.com`; actual host is `10.0.0.1`.

## Appendix A. Collected ABNF

 URI = scheme ":" hier-part [ "?" query ] [ "#" fragment ]
 Authority = [ userinfo "@" ] host [ ":" port ]
 Userinfo = *( unreserved / pct-encoded / sub-delims / ":" )
 Host = IP-literal / IPv4address / reg-name
 Pchar = unreserved / pct-encoded / sub-delims / ":" / "@"
 Query = *( pchar / "/" / "?" )
 Fragment = *( pchar / "/" / "?" )
 Pct-encoded = "%" HEXDIG HEXDIG
 Unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
 Gen-delims = ":" / "/" / "?" / "#" / "[" / "]" / "@"
 Sub-delims = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="

## Appendix B. Parsing URI Reference with Regular Expression

 ^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?

 $2 = scheme, $4 = authority, $5 = path, $7 = query, $9 = fragment
