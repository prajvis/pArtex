# RFC 9112 — HTTP/1.1 (Security-Focused Extract)

> Full specification: RFC 9112 (https://www.rfc-editor.org/rfc/rfc9112)
> Sections included: 2 (Message Format, Parsing, Version), 3 (Request Line, Request Target, Reconstructing Target URI), 4 (Status Line), 5 (Field Syntax, Obsolete Line Folding), 6 (Message Body, Transfer-Encoding, Content-Length, Message Body Length), 7 (Transfer Codings, Chunked), 8 (Incomplete Messages), 9 (Connection Management), 11 (Security Considerations)
> Sections omitted: 1 (Introduction), 10 (Enclosing Messages as Data), 12 (IANA Considerations), 13 (References), Appendices (Collected ABNF, MIME Differences, Changes), Acknowledgements, Index

---

## 2. Message

### 2.1. Message Format

HTTP/1.1 message consists of start-line followed by CRLF, zero or more header field lines (each ending with CRLF), empty line indicating end of header section, and optional message body.

```
HTTP-message = start-line CRLF
               *( field-line CRLF )
               CRLF
               [ message-body ]
```

### 2.2. Message Parsing

**Critical for request smuggling prevention:**

Server MUST reject, with 400 (Bad Request) response, any received request message where whitespace is found between start-line and first header field.

Recipient that receives whitespace between start-line and first header field MUST either reject message as invalid or consume each whitespace-preceded line without further processing.

Server MUST read entire request header section before interpreting request message, since later header fields may include conditionals, authentication credentials, or deliberately misleading duplicate header fields.

If server receives both Transfer-Encoding and Content-Length header fields in request, it MUST treat request as invalid. Server MAY reject request with 400 response or process request using Transfer-Encoding while ignoring Content-Length.

Recipient MUST can parse chunked transfer coding because it plays crucial role in framing messages when content size is not known in advance.

### 2.3. HTTP Version

```
HTTP-version = HTTP-name "/" DIGIT "." DIGIT
HTTP-name    = %s"HTTP"
```

Server SHOULD send 505 (HTTP Version Not Supported) response when it receives request with major version it does not support.

---

## 3. Request Line

```
request-line = method SP request-target SP HTTP-version
```

Server that receives method longer than any that it implements SHOULD respond with 501 (Not Implemented) status code. Server that receives request-target longer than any URI it wishes to parse MUST respond with 414 (URI Too Long) status code.

Recipients of invalid request-line SHOULD respond with 400 (Bad Request) error.

**Robustness warning:** Various ad hoc limitations on request-line length are found in practice. Recipient SHOULD can parse request-lines of at least 8000 octets.

### 3.2. Request Target

Four forms of request target:
- **origin-form**: `absolute-path [ "?" query ]` — most common, used with direct connections
- **absolute-form**: `absolute-URI` — used with proxies
- **authority-form**: `uri-host ":" port` — used only with CONNECT
- **asterisk-form**: `"*"` — used only with server-wide OPTIONS

#### 3.2.1. Origin-form

If target URI's path component is empty, client MUST send "/" as path. Client MUST send target URI in same form used for origin or proxy connection.

#### 3.2.2. Absolute-form

When making request to proxy, client MUST send target URI in absolute-form. Proxy MUST NOT change absolute-form of request target when forwarding to next inbound server (except for required path normalization).

### 3.3. Reconstructing Target URI

Server determines target URI from request-target and Host header field. If request-target is in authority-form or asterisk-form, target URI is request-target. Otherwise, server applies its configuration to determine whether request-target corresponds to uri-host and port in Host header field.

If target URI's host is not found in server's configuration, server MUST respond with 400 (Bad Request) and close connection.

---

## 4. Status Line

```
status-line = HTTP-version SP status-code SP [ reason-phrase ]
status-code = 3DIGIT
```

Client MUST can parse status-lines of at least 8000 octets.

---

## 5. Field Syntax

### 5.1. Field Line Parsing

No whitespace is allowed between field name and colon. Server MUST reject, with 400 response, any received request that contains whitespace between header field name and colon.

Proxy MUST NOT forward such messages without first removing invalid whitespace-preceded field line.

### 5.2. Obsolete Line Folding

Server that receives obs-fold in request message that is not within message/http container MUST either reject message with 400 (Bad Request) or replace each received obs-fold with one or more SP octets before interpreting field value.

Proxy or gateway MUST NOT forward message with obs-fold unless field is known to always allow obs-fold.

User agent that receives obs-fold in response message that is not within message/http container MUST replace each received obs-fold with one or more SP octets before interpreting field value.

---

## 6. Message Body

 Message body in request is signaled by Content-Length or Transfer-Encoding header field.

### 6.1. Transfer-Encoding

Transfer-Encoding lists transfer codings applied to message body to form message content.

Server MUST NOT send Transfer-Encoding in response with status code of 1xx or 204. Server MUST NOT send Transfer-Encoding in 2xx response to CONNECT request.

**Critical:** server MUST NOT apply Transfer-Encoding to response to HEAD request or in 304 (Not Modified) response if transfer coding is not "chunked".

Transfer-Encoding was added in HTTP/1.1. Client MUST NOT send request containing Transfer-Encoding unless it knows server handles HTTP/1.1 (or later) requests.

Server that receives request message with transfer coding it does not understand SHOULD respond with 501 (Not Implemented).

**Request smuggling prevention:** If Transfer-Encoding header field is present in request and chunked transfer coding is not final encoding, message body length cannot be determined reliably; server MUST respond with 400 (Bad Request) and then close connection.

If Transfer-Encoding header field is present in response and chunked transfer coding is not final encoding, message body length is determined by reading until server closes connection.

Server MUST NOT send response containing Transfer-Encoding unless corresponding request indicates HTTP/1.1 (or later).

### 6.2. Content-Length

When message does not have Transfer-Encoding header field, Content-Length provides anticipated size. If sender closes connection or recipient times out before indicated number of octets are received, recipient MUST consider message to be incomplete.

### 6.3. Message Body Length

**This is core section exploited in request smuggling attacks.**

Length of message body is determined by one of following (in priority order):

1. Any response to HEAD request and any response with 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by first empty line after header fields, regardless of header fields present in message, and thus cannot contain message body or trailer section.

2. Any 2xx (Successful) response to CONNECT request implies that connection will become tunnel after empty line. Client MUST ignore any Content-Length or Transfer-Encoding header fields received in such message.

3. **If message is received with both Transfer-Encoding and Content-Length header field, Transfer-Encoding overrides Content-Length.** Such message may indicate attempt to perform request smuggling or response splitting and ought to be handled as error. Intermediary that chooses to forward message MUST first remove Content-Length field and process Transfer-Encoding (as described below) before forwarding message downstream.

4. If Transfer-Encoding header field is present and chunked transfer coding is final encoding, message body length is determined by reading and decoding chunked data until transfer coding indicates data is complete.

5. If valid Content-Length header field is present without Transfer-Encoding, its decimal value defines expected message body length in octets.

6. If this is request message and none of above are true, message body length is zero.

7. Otherwise, this is response message without declared message body length, so message body length is determined by number of octets received before server closing connection.

**If message is received without Transfer-Encoding and with invalid Content-Length (e.g., with multiple differing values), then message framing is invalid and recipient MUST treat it as unrecoverable error, unless field value can be successfully parsed as comma-separated list with all values identical (in which case single value is used). If unrecoverable error is in request, server MUST respond with 400. If in response received by proxy, proxy MUST close connection and MUST NOT forward it. If in response received by user agent, user agent MUST close connection and discard received response.**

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
chunk-size     = 1*HEXDIG
last-chunk     = 1*("0") [ chunk-ext ] CRLF
```

Recipient MUST can parse and decode chunked transfer coding.

#### 7.1.1. Chunk Extensions

Recipient MUST ignore unrecognized chunk extensions. Server ought to limit total length of chunk extensions received in request to reasonable amount. Server that receives excessively large chunk extensions MAY discard them or respond with 400.

#### 7.1.3. Decoding Chunked

Process for decoding chunked:
1. Read chunk-size, chunk-ext (if any), and CRLF.
2. Read chunk-data of chunk-size octets.
3. Read CRLF at end of chunk-data.
4. Repeat steps 1-3 until chunk-size of zero is received.
5. Read trailer-section (if any) and final CRLF.

---

## 8. Handling Incomplete Messages

Server that receives incomplete request message, usually due to canceled request or triggered timeout, MAY send error response before closing connection.

Client that receives incomplete response message MUST record message as incomplete. Incomplete responses can be cached if explicitly allowed (e.g., using Cache-Control: incomplete-ok extension) or marked as partial.

If response terminates in middle of header section (before empty line), recipient MUST consider message to be incomplete and close connection.

If response body is terminated by connection closing, client MUST consider that response is incomplete if header section contained Content-Length or Transfer-Encoding header field indicating that more data was expected.

---

## 9. Connection Management

### 9.2. Associating Response to Request

HTTP/1.1 does not include request identifier for associating response with its request. Client MUST can determine response to correct request by maintaining order in which requests were sent on that connection.

Client that receives data on connection that doesn't correspond to any known request MUST consider response to be error and close connection.

### 9.3. Persistence

HTTP/1.1 defaults to persistent connections. Client or server that does not support persistent connections MUST send "close" connection option in every message.

#### 9.3.2. Pipelining

Client that supports persistent connections MAY "pipeline" its requests (send multiple requests without waiting for each response). Server MUST send its responses to pipelined requests in same order that requests were received.

Client MUST NOT pipeline requests with non-idempotent methods. Client SHOULD NOT pipeline requests until it has received at least one response on connection.

### 9.6. Tear-down

Client that sends "close" connection option MUST NOT send further requests on that connection and MUST close connection after reading final response.

Server that receives "close" connection option MUST initiate closure of connection after it sends final response to request that contained "close".

---

## 11. Security Considerations

### 11.1. Response Splitting

Response splitting (a.k.a. CRLF injection) is common technique used to exploit vulnerabilities in servers that incorporate untrusted data into header field values. If data includes CR and/or LF characters, attacker can inject additional header fields or entirely new messages.

**Mitigations:** Servers MUST NOT include untrusted data in header field values without proper encoding or validation. Any CR, LF, or NUL characters in field values MUST be rejected or replaced.

### 11.2. Request Smuggling

Request smuggling is technique that exploits differences in message parsing between HTTP processors to "smuggle" request past security controls or to cause second request to be processed as part of different connection's request stream.

**Root cause:** Because HTTP/1.1 provides two different mechanisms for determining length of message body (Transfer-Encoding and Content-Length), attacker can craft message that is interpreted differently by front-end proxy and back-end server.

**Mitigations:**
- If message is received with both Transfer-Encoding and Content-Length, Transfer-Encoding overrides Content-Length
- Intermediaries that choose to forward such messages MUST first remove Content-Length field
- Servers MUST respond with 400 to requests where Transfer-Encoding and Content-Length conflict
- Implementations MUST use same message parsing behavior throughout processing chain

### 11.3. Message Integrity

HTTP does not define specific mechanism for ensuring message integrity. Content-Length only provides check on message body length, not on integrity of data. TLS provides integrity checking at transport level.

### 11.4. Message Confidentiality

HTTP relies on underlying transport protocols (e.g., TLS) for confidentiality. Messages sent over TCP without TLS are visible to any entity with access to network.
