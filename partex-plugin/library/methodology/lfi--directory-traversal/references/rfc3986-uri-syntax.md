# RFC 3986 — URI Generic Syntax (Security-Focused Extract)

> Full spec: RFC 3986 (https://www.rfc-editor.org/rfc/rfc3986)
> Sections: 2 (Characters), 3 (Syntax Components), 4 (Usage), 5.2 (Relative Resolution), 5.2.4 (Remove Dot Segments), 6 (Normalization/Comparison), 7 (Security), Appendix A (ABNF), Appendix B (Parsing Regex)

## 2. Characters

### 2.1. Percent-Encoding

Pct-encoded = "%" HEXDIG HEXDIG. Uppercase 'A'-'F' equivalent to lowercase.

### 2.2. Reserved Characters

 Reserved = gen-delims / sub-delims
 Gen-delims = ":" / "/" / "?" / "#" / "[" / "]" / "@"
 Sub-delims = "!" / "$" / "&" / "'" / "(" / ")"
 / "*" / "+" / "," / ";" / "="

URIs differing in replacement of reserved char with its pct-encoded form are **not equivalent**.

### 2.3. Unreserved Characters

 Unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"

URIs differing in pct-encoding of unreserved chars **are equivalent**.

### 2.4. When to Encode or Decode

Implementations must not encode/decode same string more than once — risks misinterpreting `%` as encoding boundary.

## 3. Syntax Components

 URI = scheme ":" hier-part [ "?" query ] [ "#" fragment ]
 Hier-part = "//" authority path-abempty / path-absolute / path-rootless / path-empty

Component diagram:
 Foo://example.com:8042/over/there?name=ferret#nose
 \_/ \______________/\_________/ \_________/ \__/
 scheme   authority      path        query   fragment

### 3.1. Scheme

 Scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )

Case-insensitive, canonical lowercase.

### 3.2. Authority

 Authority = [ userinfo "@" ] host [ ":" port ]

Preceded by `//`, terminated by `/`, `?`, `#`, or end.

#### 3.2.1. User Information

 Userinfo = *( unreserved / pct-encoded / sub-delims / ":" )

`user:password` deprecated. Renderers should distinguish userinfo (Section 7.6 — phishing risk).

#### 3.2.2. Host

 Host = IP-literal / IPv4address / reg-name
 IP-literal = "[" ( IPv6address / IPvFuture ) "]"
 IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )

IPv4address: dotted-decimal only per grammar (other forms platform-dependent — see 7.4).

 IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet
 Dec-octet = DIGIT; 0-9 / %x31-39 DIGIT; 10-99 / "1" 2DIGIT; 100-199 / "2" %x30-34 DIGIT; 200-249 / "25" %x30-35; 250-255
 Reg-name = *( unreserved / pct-encoded / sub-delims )

#### 3.2.3. Port

 Port = *DIGIT

Omit `:port` if empty or default.

### 3.3. Path

 Path-abempty = *( "/" segment )
 Path-absolute = "/" [ segment-nz *( "/" segment ) ]
 Segment = *pchar
 Segment-nz = 1*pchar
 Segment-nz-nc = 1*( unreserved / pct-encoded / sub-delims / "@" )
 Pchar = unreserved / pct-encoded / sub-delims / ":" / "@"

`.` and `..` (**dot-segments**) interpreted within path hierarchy, removed during resolution (Section 5.2).

### 3.4. Query

 Query = *( pchar / "/" / "?" )

### 3.5. Fragment

 Fragment = *( pchar / "/" / "?" )

Fragment dereferenced solely by user agent.

## 4. Usage

 URI-reference = URI / relative-ref
 Relative-ref = relative-part [ "?" query ] [ "#" fragment ]
 Relative-part = "//" authority path-abempty / path-absolute / path-noscheme / path-empty

`//` prefix = network-path reference. `/` prefix = absolute-path reference. No slash = relative-path reference.

 Absolute-URI = scheme ":" hier-part [ "?" query ]

## 5.2. Relative Resolution

### 5.2.2. Transform References

 (R.scheme, R.authority, R.path, R.query, R.fragment) = parse(R);

 If defined(R.scheme) then
 T.scheme = R.scheme; T.authority = R.authority; T.path = remove_dot_segments(R.path); T.query = R.query;
 Else
 If defined(R.authority) then
 T.authority = R.authority; T.path = remove_dot_segments(R.path); T.query = R.query;
 Else
 If (R.path == "") then
 T.path = Base.path;
 If defined(R.query) then T.query = R.query; Else T.query = Base.query; Endif;
 Else
 If (R.path starts-with "/") then T.path = remove_dot_segments(R.path);
 Else T.path = merge(Base.path, R.path); T.path = remove_dot_segments(T.path); Endif;
 T.query = R.query;
 Endif;
 T.authority = Base.authority;
 Endif;
 T.scheme = Base.scheme;
 Endif;
 T.fragment = R.fragment;

### 5.2.3. Merge Paths

If base has authority + empty path: return `/` + reference path; else return reference path appended to all-but-last segment of base path.

### 5.2.4. Remove Dot Segments

Removes `.`/`..` complete path segments:

1. Init input buffer with path components, output buffer empty.
2. While input not empty:
 - A. Input begins `../` or `./` → remove prefix
 - B. Input begins `/./` or `/.` (complete segment) → replace prefix with `/`
 - C. Input begins `/../` or `/..` (complete segment) → replace with `/` + remove last output segment
 - D. Input is only `.` or `..` → remove
 - E. Move first segment from input to output
3. Return output.

Example:
 Input: /a/b/c/./../../g
 Result: /a/g

`..` cannot change authority. Excess `..` removed:
 "../../../g" = "http://a/g"
 "../../../../g" = "http://a/g"

`..` only removed as complete segment:
 "g." = "http://a/b/c/g." (dot is part of segment)
 "..g" = "http://a/b/c/..g" (dot-dot is part of segment)

### 5.3. Component Recomposition

 Result = ""; append scheme + ":"; append "//" + authority; append path; append "?" + query; append "#" + fragment.

## 6. Normalization and Comparison

#### 6.2.1. Simple String Comparison

Identical strings = equivalent.

#### 6.2.2. Syntax-Based Normalization

- **Case**: scheme/host lowercase. Pct-encoding hex uppercase.
- **Pct-Encoding**: decode pct-encoded octets corresponding to unreserved chars.
- **Path Segment**: apply remove_dot_segments.

 Example://a/b/c/%7Bfoo%7D  ≡  EXAMPLE://a/./b/../b/%63/%7bfoo%7d

#### 6.2.3. Scheme-Based Normalization

`http` default port 80, empty path = `/`. Equivalent:
 http://example.com ≡ http://example.com/ ≡ http://example.com:/ ≡ http://example.com:80/

`http://example.com/?` ≠ `http://example.com/`.

## 7. Security Considerations

### 7.2. Malicious Construction

Apps should prevent dereference of well-known ports (0-1023) unless protocol matches. Pct-encoded octets matching delimiters for resolution protocol (e.g., CR/LF for TELNET) must not be decoded before transmission.

### 7.3. Back-End Transcoding

**Split URI into components/subcomponents before decoding** (else decoded octets mistaken for delimiters). Security checks after decoding.

`%00` (NUL) should be rejected unless raw data expected. Filesystem path interpretation: special meaning for `/`, `\`, `:`, `[`, `]`, and names like `.`, `..`, `...`, `aux`, `lpt`.

### 7.4. Rare IP Address Formats

URI grammar only allows dotted-decimal IPv4, but `gethostbyname()`/`inet_aton()` accept more:
- **Dotted three numbers**: last = 16-bit (Class B)
- **Dotted two numbers**: last = 24-bit (Class A)
- **Single number**: 32-bit
- **Mixed radix**: decimal/octal (leading 0)/hex (leading 0x)

Security risk if filtering by IP string. Convert to numeric, filter on value.

### 7.6. Semantic Attacks

 Ftp://cnn.example.com&story=breaking_news@10.0.0.1/top_story.htm
 → user assumes 'cnn.example.com'; actual host is '10.0.0.1'

## Appendix A. Collected ABNF

 URI = scheme ":" hier-part [ "?" query ] [ "#" fragment ]
 Hier-part = "//" authority path-abempty / path-absolute / path-rootless / path-empty
 URI-reference = URI / relative-ref
 Absolute-URI = scheme ":" hier-part [ "?" query ]
 Relative-ref = relative-part [ "?" query ] [ "#" fragment ]
 Relative-part = "//" authority path-abempty / path-absolute / path-noscheme / path-empty
 Scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
 Authority = [ userinfo "@" ] host [ ":" port ]
 Userinfo = *( unreserved / pct-encoded / sub-delims / ":" )
 Host = IP-literal / IPv4address / reg-name
 Port = *DIGIT
 Reg-name = *( unreserved / pct-encoded / sub-delims )
 Path-abempty = *( "/" segment )
 Path-absolute = "/" [ segment-nz *( "/" segment ) ]
 Path-noscheme = segment-nz-nc *( "/" segment )
 Path-rootless = segment-nz *( "/" segment )
 Path-empty = 0<pchar>
 Segment = *pchar
 Segment-nz = 1*pchar
 Segment-nz-nc = 1*( unreserved / pct-encoded / sub-delims / "@" )
 Pchar = unreserved / pct-encoded / sub-delims / ":" / "@"
 Query = *( pchar / "/" / "?" )
 Fragment = *( pchar / "/" / "?" )
 Pct-encoded = "%" HEXDIG HEXDIG
 Unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
 Reserved = gen-delims / sub-delims
 Gen-delims = ":" / "/" / "?" / "#" / "[" / "]" / "@"
 Sub-delims = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="

## Appendix B. Parsing URI Reference with Regular Expression

 ^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?

 $2 = scheme
 $4 = authority
 $5 = path
 $7 = query
 $9 = fragment
