# RFC 9112 — HTTP/1.1 (Security-Focused Extract)

> Full specification: RFC 9112 (https://www.rfc-editor.org/rfc/rfc9112)
> Sections included: 2 (Message Format, Parsing, Version), 3 (Request Line, Request Target, Reconstructing Target URI), 4 (Status Line), 5 (Field Syntax, Obsolete Line Folding), 6 (Message Body, Transfer-Encoding, Content-Length, Message Body Length), 7 (Transfer Codings, Chunked), 8 (Incomplete Messages), 9 (Connection Management), 11 (Security Considerations)
> Sections omitted: 1 (Introduction), 10 (Enclosing Messages as Data), 12 (IANA Considerations), 13 (References), Appendices, Acknowledgements, Index

---

## 2. Message

### 2.1. Message Format

```
HTTP-message = start-line CRLF
               *( field-line CRLF )
               CRLF
               [ message-body ]
```

### 2.2. Message Parsing

**Critical for request smuggling prevention:**

Server MUST reject (400) any request where whitespace is found between start-line and first header field.

Server MUST read entire request header section before interpreting — later fields may include conditionals, credentials, or misleading duplicate headers.

If server receives both Transfer-Encoding and Content-Length, it MUST treat request as invalid. MAY reject with 400 or process using Transfer-Encoding while ignoring Content-Length.

Recipient MUST be able to parse chunked transfer coding.

### 2.3. HTTP Version

```
HTTP-version = HTTP-name "/" DIGIT "." DIGIT
HTTP-name    = %s"HTTP"
```

Server SHOULD send 505 when receiving request with unsupported major version.

---

## 3. Request Line

```
request-line = method SP request-target SP HTTP-version
```

Server receiving method longer than any it implements SHOULD return 501. Server receiving request-target longer than any URI it wishes to parse MUST return 414.

Recipients of invalid request-line SHOULD return 400.

**Robustness:** Recipients SHOULD be able to parse request-lines of at least 8000 octets.

### 3.2. Request Target

Four forms:
- **origin-form**: `absolute-path [ "?" query ]` — most common
- **absolute-form**: `absolute-URI` — used with proxies
- **authority-form**: `uri-host ":" port` — only with CONNECT
- **asterisk-form**: `"*"` — only with server-wide OPTIONS

### 3.3. Reconstructing Target URI

If target URI's host is not found in server configuration, server MUST return 400 and close connection.

---

## 4. Status Line

```
status-line = HTTP-version SP status-code SP [ reason-phrase ]
status-code = 3DIGIT
```

Client MUST be able to parse status-lines of at least 8000 octets.

---

## 5. Field Syntax

### 5.1. Field Line Parsing

No whitespace allowed between field name and colon. Server MUST reject (400) requests containing such whitespace.

Proxy MUST NOT forward such messages without removing the invalid field line first.

### 5.2. Obsolete Line Folding

Server receiving obs-fold in request MUST either reject (400) or replace with one or more SP before interpreting. Proxy or gateway MUST NOT forward obs-fold unless field is known to always allow it.

---

## 6. Message Body

### 6.1. Transfer-Encoding

Server MUST NOT send Transfer-Encoding in 1xx or 204 responses, or in 2xx response to CONNECT.

Transfer-Encoding was added in HTTP/1.1. Client MUST NOT send request containing it unless server is known to handle HTTP/1.1+.

**Request smuggling prevention:** If Transfer-Encoding is present and chunked is not the final encoding, message body length cannot be determined reliably — server MUST return 400 and close connection.

### 6.2. Content-Length

If sender closes connection or recipient times out before indicated bytes received, recipient MUST consider message incomplete.

### 6.3. Message Body Length

**Core section exploited in request smuggling.** Priority order:

1. HEAD responses and 1xx/204/304 responses: always terminated by first empty line; cannot contain body.
2. 2xx response to CONNECT: connection becomes tunnel after empty line. Client MUST ignore Content-Length/Transfer-Encoding.
3. **If both Transfer-Encoding and Content-Length present, Transfer-Encoding overrides Content-Length.** Intermediary forwarding such message MUST first remove Content-Length and process Transfer-Encoding.
4. If chunked is final Transfer-Encoding: body length from chunked decoding.
5. If valid Content-Length without Transfer-Encoding: decimal value defines expected body length.
6. Request with none of above: body length is zero.
7. Response: length determined by connection close.

**Invalid Content-Length (multiple differing values):** framing is invalid; recipient MUST treat as unrecoverable error. Server: 400. Proxy: close connection, do not forward. User agent: close connection, discard response.

---

## 7. Transfer Codings

### 7.1. Chunked Transfer Coding

```
chunked-body   = *chunk
                 last-chunk
                 trailer-section
                 CRLF
chunk          = chunk-size [ chunk-ext ] CRLF
                 chunk-data CRLF
last-chunk     = 1*("0") [ chunk-ext ] CRLF
```

#### 7.1.1. Chunk Extensions

Recipient MUST ignore unrecognized chunk extensions. Server **ought to limit total length** of chunk extensions received in request. Server receiving excessively large extensions MAY discard or return 400.

#### 7.1.3. Decoding Chunked

1. Read chunk-size, chunk-ext (if any), CRLF
2. Read chunk-data of chunk-size octets
3. Read CRLF after chunk-data
4. Repeat until chunk-size zero
5. Read trailer-section (if any) and final CRLF

---

## 8. Handling Incomplete Messages

Server receiving incomplete request MAY send error response before closing connection.

Client receiving incomplete response MUST record as incomplete.

If response terminates mid-header section (before empty line), recipient MUST consider incomplete and close connection.

If response body terminated by connection closing: client MUST consider response incomplete if Content-Length or Transfer-Encoding indicated more data expected.

---

## 9. Connection Management

### 9.3. Persistence

HTTP/1.1 defaults to persistent connections.

#### 9.3.2. Pipelining

Client supporting persistent connections MAY pipeline requests without waiting for each response.

Server MUST send responses to pipelined requests in same order received.

Client MUST NOT pipeline non-idempotent method requests.

### 9.6. Tear-down

Client sending "close" MUST NOT send further requests and MUST close after reading final response.

Server receiving "close" MUST initiate closure after sending final response.

---

## 11. Security Considerations

### 11.1. Response Splitting

CRLF injection: if data including CR/LF characters is incorporated into header values, attacker can inject additional fields or entirely new messages.

**Mitigations:** Servers MUST NOT include untrusted data in header values without proper encoding. CR, LF, NUL in field values MUST be rejected or replaced.

### 11.2. Request Smuggling

Exploits differences in message parsing between HTTP processors to "smuggle" requests past security controls.

**Root cause:** Two mechanisms for determining body length (Transfer-Encoding and Content-Length) allow crafted messages interpreted differently by front-end proxy and back-end server.

**Mitigations:**
- Transfer-Encoding overrides Content-Length when both present
- Intermediaries forwarding such messages MUST remove Content-Length first
- Servers MUST respond 400 when Transfer-Encoding and Content-Length conflict
- Entire processing chain MUST use same message parsing behavior

### 11.3. Message Integrity

HTTP provides no specific mechanism for message integrity. Content-Length only checks body length, not data integrity. TLS provides transport-level integrity.
