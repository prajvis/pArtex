# RFC 9110 — HTTP Semantics (Security-Focused Extract)

> Full specification: RFC 9110 (https://www.rfc-editor.org/rfc/rfc9110)
> Sections included: 2.3-2.4 (Length Requirements, Error Handling), 3.3 (Connections), 3.7 (Intermediaries), 5.1-5.5 (Fields), 6.1 (Framing), 7.1-7.8 (Routing, Host, Forwarding, Upgrade), 8.3 (Content-Type), 8.6 (Content-Length), 9.1-9.3 (Methods), 17 (Security Considerations)
> Sections omitted: 1 (Introduction), 3.1-3.2 (Resources, Representations), 3.5-3.6 (User Agents, Origin Server), 4 (URI details), 5.6 (Field value rules), 6.2-6.6 (Control Data, Headers, Content, Trailers, Metadata), 8.1-8.2 (Representation Data/Metadata), 8.4-8.5 (Content-Encoding, Content-Language), 8.7-8.8 (Content-Location, Validators), 10-16 (Context Fields, Authentication, Content Negotiation, Conditional Requests, Range Requests, Status Codes, Extensibility), 18-19 (IANA, References), Appendices

---

## 2.3. Length Requirements

HTTP does not have specific limit on length of request line, URI, or header field. Servers that receive request-target longer than any URI server wishes to parse MUST respond with 414 (URI Too Long) status code.

Recipient MUST anticipate potentially large decimal numerals and prevent parsing errors due to integer conversion overflows.

## 2.4. Error Handling

Recipient MUST interpret received protocol element according to semantics defined for it and SHOULD respond with appropriate error messages when received syntax deviates from expectations.

Sender MUST NOT generate protocol elements that do not match grammar defined by corresponding ABNF rules. Sender MUST NOT generate protocol elements that are known to be consumed by protocol in different way than sender intended.

---

## 3.3. Connections, Clients, and Servers

HTTP is defined as stateless protocol. Server MUST NOT assume that two requests on same connection are from same user agent unless connection is secured and specific to that agent.

## 3.7. Intermediaries

Three common forms: proxy, gateway (reverse proxy), and tunnel.

All HTTP requirements applicable to origin server also apply to outbound communication of gateway.

Network intermediaries are indistinguishable (at protocol level) from on-path attacker, often introducing security flaws or interoperability problems due to mistakenly violating HTTP semantics.

Interception proxy (transparent proxy) filters or redirects outgoing TCP port 80 packets without being chosen by client.

---

## 5. Fields

### 5.1. Field Names

Field names are case-insensitive.

Proxy MUST forward unrecognized header fields unless field name is listed in Connection header field or proxy is specifically configured to block or transform such fields.

### 5.3. Field Order

Order in which field lines with same name are received is significant; proxy MUST NOT change order of these field line values when forwarding message.

Sender MUST NOT generate multiple field lines with same name unless that field's definition allows multiple field line values to be recombined as comma-separated list.

Server MUST NOT apply request to target resource until it receives entire request header section, since later header field lines may include conditionals, authentication credentials, or deliberately misleading duplicate header fields that could impact request processing.

### 5.4. Field Limits

Server that receives request header field line, field value, or set of fields larger than it wishes to process MUST respond with appropriate 4xx status code. Ignoring such header fields would increase server's vulnerability to request smuggling attacks.

### 5.5. Field Values

Field values containing CR, LF, or NUL characters are invalid and dangerous. Recipient of CR, LF, or NUL within field value MUST either reject message or replace each of those characters with SP before further processing or forwarding.

---

## 6.1. Framing and Completeness

Each major version of HTTP defines its own form of message framing. Each version-specific message framing mechanism defines how to determine beginning and end of each message.

---

## 7. Routing HTTP Messages

### 7.1. Determining Target Resource

URI reference is resolved to its absolute form to obtain "target URI". Upon receipt of client's request, server reconstructs target URI from received components in accordance with their local configuration and incoming connection context.

### 7.2. Host and:authority

"Host" header field provides host and port information from target URI.

User agent MUST generate Host header field in request unless it sends that information as ":authority" pseudo-header field.

**Security:** host and port information acts as application-level routing mechanism and is frequent target for malware seeking to poison shared cache or redirect request to unintended server. Interception proxy is particularly vulnerable if it relies on host and port information for redirecting requests to internal servers, or for use as cache key, without first verifying that intercepted connection is targeting valid IP address for that host.

### 7.3. Routing Inbound Requests

Routing decisions: to cache, to proxy, or to origin server.

### 7.4. Rejecting Misdirected Requests

If Host header field differs from connection's host or port, this may indicate attempt to bypass security filters, trick server into delivering non-public content, or poison cache.

Unless connection is from trusted gateway, origin server MUST reject request if any scheme-specific requirements for target URI are not met. Request for "https" resource MUST be rejected unless received over connection secured via valid certificate.

421 (Misdirected Request) status code indicates origin server has rejected request because it appears to have been misdirected.

### 7.6. Message Forwarding

Intermediary not acting as tunnel MUST implement Connection header field and exclude fields from being forwarded that are only intended for incoming connection.

Intermediary MUST NOT forward message to itself unless protected from infinite request loop.

#### 7.6.1. Connection

Intermediaries MUST parse received Connection header field before forwarding and, for each connection-option, remove any header or trailer field(s) with same name, then remove Connection header field itself.

Intermediaries SHOULD remove or replace fields known to require removal before forwarding:
- Proxy-Connection
- Keep-Alive
- TE
- Transfer-Encoding
- Upgrade

#### 7.6.3. Via

Proxy MUST send appropriate Via header field in each message it forwards. Intermediary used as portal through network firewall SHOULD NOT forward names and ports of hosts within firewall region.

### 7.7. Message Transformations

Proxy MUST NOT modify "absolute-path" and "query" parts of received target URI when forwarding.

Proxy MUST NOT transform content of response that contains no-transform cache directive.

### 7.8. Upgrade

Upgrade header field provides mechanism for transitioning from HTTP/1.1 to another protocol on same connection (e.g., WebSocket).

Server that sends 101 (Switching Protocols) response MUST send Upgrade header field indicating new protocol(s). Server MUST NOT switch to protocol not indicated by client.

Sender of Upgrade MUST also send "Upgrade" connection option in Connection header field. Server that receives Upgrade in HTTP/1.0 request MUST ignore it.

---

## 8.3. Content-Type

Sender that generates message containing content SHOULD generate Content-Type header field. Content-Type is defined as singleton field but is sometimes incorrectly generated multiple times, leading to potential interoperability and security issues if different implementations have different error handling behaviors.

**MIME sniffing** risks drawing incorrect conclusions about data, which may expose user to additional security risks (e.g., privilege escalation).

## 8.6. Content-Length

Content-Length indicates associated representation's data length as decimal non-negative integer number of octets.

**Critical for security:** Because Content-Length is used for message delimitation in HTTP/1.1, its field value can impact how message is parsed by downstream recipients even when immediate connection is not using HTTP/1.1. Content-Length field value inconsistent with received message framing may cause security failure due to request smuggling or response splitting.

Sender MUST NOT forward message with Content-Length header field value that is known to be incorrect.

Recipient of Content-Length header field value consisting of same decimal value repeated as comma-separated list (e.g., "Content-Length: 42, 42") MAY either reject message as invalid or replace that invalid field value with single instance.

Server MUST NOT send Content-Length in any response with status code of 1xx or 204, or in any 2xx response to CONNECT request.

---

## 9. Methods

### 9.1. Overview

| Method | Description | Safe | Idempotent |
|--------|-------------|------|------------|
| GET | Transfer current representation | Yes | Yes |
| HEAD | Same as GET, no response content | Yes | Yes |
| POST | Resource-specific processing | No | No |
| PUT | Replace target resource | No | Yes |
| DELETE | Remove target resource | No | Yes |
| CONNECT | Establish tunnel | No | No |
| OPTIONS | Describe communication options | Yes | Yes |
| TRACE | Message loop-back test | Yes | Yes |

All general-purpose servers MUST support GET and HEAD.

### 9.2. Common Method Properties

#### 9.2.1. Safe Methods

GET, HEAD, OPTIONS, and TRACE are safe (read-only). Resource owner MUST disable or disallow unsafe actions when accessed using safe request method.

#### 9.2.2. Idempotent Methods

PUT, DELETE, and safe methods are idempotent. Proxy MUST NOT automatically retry non-idempotent requests.

### 9.3. Method Definitions

#### GET

Content received in GET request has no generally defined semantics and may lead some implementations to reject request because of its potential as request smuggling attack. Client SHOULD NOT generate content in GET request unless made directly to origin server that has previously indicated support.

#### POST

Responses to POST are only cacheable when they include explicit freshness information and Content-Location header field matching POST's target URI.

#### CONNECT

CONNECT method requests establishment of tunnel to server identified by target resource. It is intended for use with proxy that can dynamically switch to being tunnel.

---

## 17. Security Considerations

### 17.1. Establishing Authority

"https" scheme is intended to prevent (or reveal) many attacks on establishing authority, provided negotiated connection is secured and client properly verifies server's identity matches target URI's authority component.

### 17.2. Risks of Intermediaries

HTTP intermediaries are inherently situated for on-path attacks. Intermediaries that contain shared cache are especially vulnerable to cache poisoning attacks.

### 17.3. Attacks Based on File and Path Names

Origin servers need to avoid accessing names that have special significance to system when mapping target resource to files. ".." path traversal and OS-specific device names are common attack vectors.

### 17.4. Attacks Based on Command, Code, or Query Injection

Data received in request cannot be trusted. Attacker could construct any request data element (method, target URI, header fields, content) to contain data misinterpreted as command, code, or query. SQL injection through Host, Referer, and other header fields is common.

### 17.5. Attacks via Protocol Element Length

Parsers are often vulnerable to attacks based on sending long (or slow) streams of data. Recipients ought to carefully limit processing of request methods, response status phrases, field names, numeric values, and chunk lengths. Failure can result in arbitrary code execution due to buffer or arithmetic overflows.

### 17.6. Attacks Using Shared-Dictionary Compression

Attacks on encrypted protocols (e.g., BREACH) use differences in size created by dynamic compression to reveal confidential information. Mitigation: disable compression on sensitive data, or strictly separate sensitive data from attacker-controlled data.

### 17.9. Disclosure of Sensitive Information in URIs

URIs are intended to be shared, not secured. It is unwise to include sensitive, personally identifiable information in URIs. Referer header field can reveal browsing history and personal information.

### 17.10. Application Handling of Field Names

If attacker sends field named "Transfer_Encoding", naive interface may map it to same variable name as "Transfer-Encoding", resulting in potential request smuggling vulnerability.

Implementations SHOULD make field name mapping unambiguous and complete for full range of potential octets.

### 17.15. Denial-of-Service Attacks Using Range

Unconstrained multiple range requests are susceptible to DoS attacks. Servers ought to ignore, coalesce, or reject egregious range requests.

### 17.16. Authentication Considerations

HTTP authentication does not define single mechanism for maintaining credential confidentiality. Services that depend on individual user authentication require secured connection before exchanging credentials. User agents that cache credentials are encouraged to provide mechanism for discarding them under user control.
