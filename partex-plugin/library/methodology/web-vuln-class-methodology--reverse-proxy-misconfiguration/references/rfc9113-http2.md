# RFC 9113 — HTTP/2 (Security-Focused Extract)

> Full specification: RFC 9113 (https://www.rfc-editor.org/rfc/rfc9113)
> Sections included: 3 (Starting HTTP/2), 4 (HTTP Frames), 5 (Streams and Multiplexing), 6 (Frame Definitions), 7 (Error Codes), 8 (HTTP Semantics in HTTP/2), 9 (Connections), 10 (Security Considerations)
> Sections omitted: 1 (Introduction), 2 (Protocol Overview), 11 (IANA Considerations), 12 (References), Appendix (Prohibited TLS 1.2 Cipher Suites), Appendix B (Changes from RFC 7540), Acknowledgments

---

## 3. Starting HTTP/2

### 3.1. HTTP/2 Version Identification

"h2" identifies protocol where HTTP/2 uses TLS. "h2c" (cleartext) support removed.

### 3.2. Starting HTTP/2 for "https" URIs

Client uses TLS with ALPN extension. HTTP/2 over TLS uses "h2" protocol identifier.

### 3.4. HTTP/2 Connection Preface

Client preface: 24-octet sequence `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` (hex: `0x505249202a20485454502f322e300d0a0d0a534d0d0a0d0a`). MUST be followed by SETTINGS frame (MAY be empty).

Server preface: potentially empty SETTINGS frame MUST be first server frame.

Server MUST treat invalid connection preface as PROTOCOL_ERROR.

---

## 4. HTTP Frames

### 4.1. Frame Format

All frames: fixed 9-octet header + variable-length payload.

```
Frame Format:
+-----------------------------------------------+
|                 Length (24)                    |
+---------------+---------------+---------------+
|   Type (8)    |   Flags (8)   |
+-+-------------+---------------+-------------------------------+
|R|                 Stream Identifier (31)                      |
+=+=============================================================+
|                   Frame Payload (0...)                        |
+---------------------------------------------------------------+
```

- **Length**: unsigned 24-bit, payload length (excludes 9-octet header)
- **Type**: 8-bit frame type
- **Flags**: 8-bit boolean flags, frame-type-specific
- **Stream Identifier**: 31-bit (0x0 = connection-level)

### 4.2. Frame Size

Limited by SETTINGS_MAX_FRAME_SIZE. Range: 2^14 (16,384) to 2^24-1 (16,777,215) octets.

Endpoint MUST send FRAME_SIZE_ERROR if frame exceeds maximum.

### 4.3. Field Section Compression and Decompression

HTTP/2 uses HPACK for header fields. Decode error MUST be treated as COMPRESSION_ERROR.

Each endpoint maintains separate HPACK context for sending/receiving. Receiving endpoint MUST NOT change compression context based on received headers.

---

## 5. Streams and Multiplexing

### 5.1. Stream States

Progress: idle → open → half-closed (local/remote) → closed.

Key rules:
- MUST NOT send frames other than HEADERS, PRIORITY, or RST_STREAM on idle stream
- Any other frame on idle stream MUST be treated as PROTOCOL_ERROR
- Half-closed (remote) stream: peer can no longer send. Frames received on it MUST respond with STREAM_CLOSED (except WINDOW_UPDATE, PRIORITY, RST_STREAM)

#### 5.1.1. Stream Identifiers

Client-initiated streams MUST use odd-numbered identifiers. Server-initiated MUST use even-numbered. Stream 0x0 = connection-level.

New stream ID MUST be numerically greater than all previous. Unexpected stream ID MUST respond with PROTOCOL_ERROR.

#### 5.1.2. Stream Concurrency

Limit concurrent streams via SETTINGS_MAX_CONCURRENT_STREAMS. Endpoint MUST NOT exceed peer's limit. Exceeding SHOULD be treated as PROTOCOL_ERROR or REFUSED_STREAM.

### 5.2. Flow Control

Operates on individual streams and overall connection. Only DATA frames subject to flow control.

Sender MUST NOT send flow-controlled frame exceeding space in either connection or stream window. Zero-length + END_STREAM can be sent even with no space.

SETTINGS_INITIAL_WINDOW_SIZE change can make window negative. Sender MUST NOT send new flow-controlled frames until windows return positive.

### 5.4. Error Handling

#### 5.4.1. Connection Error

Endpoint SHOULD send GOAWAY with last processed stream ID and error code, then MUST close TCP connection.

#### 5.4.2. Stream Error

Send RST_STREAM with stream ID and error code. MUST NOT send more than one RST_STREAM per stream.

---

## 6. Frame Definitions

### 6.1. DATA (type=0x0)

Arbitrary variable-length data on stream. Padding can obscure message size.

### 6.2. HEADERS (type=0x1)

Opens stream, carries field block fragment. Without END_HEADERS MUST be followed by CONTINUATION frames on same stream.

### 6.4. RST_STREAM (type=0x3)

Immediate stream termination. RST_STREAM with stream ID 0x0 = PROTOCOL_ERROR.

### 6.5. SETTINGS (type=0x4)

Configuration parameters. MUST be sent at connection start. Always apply to connection, never single stream.

Key settings:
- **SETTINGS_HEADER_TABLE_SIZE (0x1)**: Max HPACK table size (default: 4096)
- **SETTINGS_ENABLE_PUSH (0x2)**: Enable/disable server push (default: 1). Value other than 0 or 1 MUST be treated as PROTOCOL_ERROR
- **SETTINGS_MAX_CONCURRENT_STREAMS (0x3)**: Max concurrent streams (default: no limit, recommended ≥ 100)
- **SETTINGS_INITIAL_WINDOW_SIZE (0x4)**: Initial flow-control window (default: 65,535; max: 2^31-1). Values > 2^31-1 = FLOW_CONTROL_ERROR
- **SETTINGS_MAX_FRAME_SIZE (0x5)**: Max frame payload (default: 16,384; max: 2^24-1)
- **SETTINGS_MAX_HEADER_LIST_SIZE (0x6)**: Advisory max header list size

### 6.6. PUSH_PROMISE (type=0x5)

Notifies peer of stream server intends to initiate. MUST NOT send if SETTINGS_ENABLE_PUSH=0. Receiving when push disabled = PROTOCOL_ERROR.

Clients MUST NOT send PUSH_PROMISE. Servers only push on peer-initiated stream that is open or half-closed (remote).

### 6.8. GOAWAY (type=0x7)

Initiates connection shutdown or signals serious error. Enables graceful stop accepting new streams while finishing established ones.

### 6.9. WINDOW_UPDATE (type=0x8)

Implements flow control. Window exceeding 2^31-1 octets = FLOW_CONTROL_ERROR.

### 6.10. CONTINUATION (type=0x9)

Continues field block fragments. Any number can follow HEADERS or PUSH_PROMISE.

Frame other than CONTINUATION following HEADERS/PUSH_PROMISE without END_HEADERS = PROTOCOL_ERROR.

---

## 7. Error Codes

| Code | Name | Description |
|------|------|-------------|
| 0x0 | NO_ERROR | Graceful shutdown |
| 0x1 | PROTOCOL_ERROR | Protocol error detected |
| 0x2 | INTERNAL_ERROR | Implementation fault |
| 0x3 | FLOW_CONTROL_ERROR | Flow-control limits exceeded |
| 0x4 | SETTINGS_TIMEOUT | Settings not acknowledged in time |
| 0x5 | STREAM_CLOSED | Frame received for half-closed stream |
| 0x6 | FRAME_SIZE_ERROR | Frame size is incorrect |
| 0x7 | REFUSED_STREAM | Stream refused before processing |
| 0x8 | CANCEL | Stream no longer needed |
| 0x9 | COMPRESSION_ERROR | HPACK decompression failure |
| 0xa | CONNECT_ERROR | Connection error for CONNECT method |
| 0xb | ENHANCE_YOUR_CALM | Peer generating excessive load |
| 0xc | INADEQUATE_SECURITY | Underlying transport inadequate security |
| 0xd | HTTP_1_1_REQUIRED | Endpoint requires HTTP/1.1 |

---

## 8. Expressing HTTP Semantics in HTTP/2

### 8.1. HTTP Message Framing

Client sends request on new stream using HEADERS (+ optional CONTINUATION) → DATA frames for body → optional trailer HEADERS.

Response: same sequence — HEADERS for status/headers, DATA for body, optional trailing HEADERS.

#### 8.1.1. Malformed Messages

Malformed = valid HTTP but incorrect due to: prohibited headers (Connection, Transfer-Encoding), missing mandatory pseudo-headers, invalid pseudo-header values, pseudo-headers after regular headers, or uppercase header names.

Intermediaries MUST NOT forward malformed requests/responses. Malformed requests MUST be treated as PROTOCOL_ERROR.

### 8.2. HTTP Fields

#### 8.2.1. Field Validity

Field names MUST NOT contain uppercase. Request/response with uppercase header names MUST be treated as malformed.

#### 8.2.2. Connection-Specific Header Fields

HTTP/2 does not use Connection. Endpoint MUST NOT generate HTTP/2 messages with connection-specific fields (Connection, Keep-Alive, Proxy-Connection, Transfer-Encoding, Upgrade).

Exception: TE header with value "trailers" is allowed.

Any message containing connection-specific headers MUST be treated as malformed.

#### 8.2.3. Compressing Cookie Header Field

Cookie can be split into separate field lines (one or more cookie-pairs each) to improve HPACK compression.

### 8.3. HTTP Control Data

#### 8.3.1. Request Pseudo-Header Fields

- **:method**: HTTP method (REQUIRED)
- **:scheme**: URI scheme (REQUIRED for non-CONNECT)
- **:authority**: authority portion of target URI
- **:path**: path and query (REQUIRED for non-CONNECT; MUST NOT be empty for http/https URIs)

All pseudo-headers MUST appear before regular headers. Pseudo-header after regular header = malformed.

### 8.4. Server Push

Semantically equivalent to server responding to synthesized request. PUSH_PROMISE includes full request field block server attributes to request.

Client can reject pushed response via RST_STREAM. Set SETTINGS_MAX_CONCURRENT_STREAMS=0 to prevent server push.

---

## 9. HTTP/2 Connections

### 9.1.1. Connection Reuse

Connections to origin (direct or via tunnel) MAY be reused for multiple URI authority components, as long as origin is authoritative.

For "https": TLS certificate MUST be valid for new target URI's host. Client MUST NOT reuse connection if cert invalid for new target.

### 9.2. Use of TLS Features

HTTP/2 over TLS MUST use TLS 1.2+. MUST support SNI extension.

Endpoints MAY refuse prohibited cipher suites. Server receiving prohibited cipher suite in ClientHello MAY reject with `inadequate_security` alert.

---

## 10. Security Considerations

### 10.1. Server Authority

Client MUST NOT use HTTP/2 connection for requests to non-authoritative server.

### 10.2. Cross-Protocol Attacks

TLS ALPN extension and HTTP/2 connection preface minimize cross-protocol attack risk. Connection preface incompatible with HTTP/1.1 servers.

### 10.3. Intermediary Encapsulation Attacks

HTTP/2 permits header field names invalid in HTTP/1.1 (chars prohibited in tokens, e.g., colons) and values with NUL/CR/LF. Intermediary translating HTTP/2 → HTTP/1.1 MUST NOT forward invalid field names or values.

**Source of smuggling attacks:** intermediary translating without validation → attacker injects CRLF into downstream HTTP/1.1 messages.

### 10.4. Cacheability of Pushed Responses

Push request synthesized by server. Client not verifying `:authority` pseudo-header vs server cert may be vulnerable to cache poisoning.

### 10.5. Denial-of-Service Considerations

HTTP/2 can demand more resources than HTTP/1.1 (header compression state, flow control, stream multiplexing). SETTINGS_MAX_CONCURRENT_STREAMS=0 is legitimate but usable for DoS. Use ENHANCE_YOUR_CALM (0xb) to signal excessive load.

Key DoS vectors:
- Small/empty frames consuming processing time
- Excessive CONTINUATION frames (field section flooding)
- Large numbers of small streams
- HPACK bombing (crafted header blocks decompressing to enormous sizes)

#### 10.5.1. Limits on Field Block Size

SETTINGS_MAX_HEADER_LIST_SIZE is advisory. Can reject with REFUSED_STREAM or 431.

### 10.6. Use of Compression

HPACK enables CRIME-style attacks. HPACK mitigates by not using dynamic Huffman coding and limiting attacker control of compression context.

Content-level compression on responses mixing attacker-controlled + secret data → BREACH. Avoid compressing such mixed response bodies.

### 10.7. Use of Padding

Padding obscures exact frame size. Implementation MUST limit padding to max frame size.

### 10.9. Remote Timing Attacks

Stream multiplexing provides more accurate timing than HTTP/1.1 — responses on same connection can be precisely correlated.
