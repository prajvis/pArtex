# RFC 9110 — HTTP Semantics (Security-Focused Extract)

> Full specification: RFC 9110 (https://www.rfc-editor.org/rfc/rfc9110)
> Sections included: 2.3-2.4 (Length Requirements, Error Handling), 3.3 (Connections), 3.7 (Intermediaries), 5.1-5.5 (Fields), 6.1 (Framing), 7.1-7.8 (Routing, Host, Forwarding, Upgrade), 8.3 (Content-Type), 8.6 (Content-Length), 9.1-9.3 (Methods), 17 (Security Considerations)
> Sections omitted: 1 (Introduction), 3.1-3.2 (Resources, Representations), 3.5-3.6 (User Agents, Origin Server), 4 (URI details), 5.6 (Field value rules), 6.2-6.6 (Control Data, Headers, Content, Trailers, Metadata), 8.1-8.2 (Representation Data/Metadata), 8.4-8.5 (Content-Encoding, Content-Language), 8.7-8.8 (Content-Location, Validators), 10-16 (Context Fields, Authentication, Content Negotiation, Conditional Requests, Range Requests, Status Codes, Extensibility), 18-19 (IANA, References), Appendices

---

## 2.3. Length Requirements

HTTP has no specific limit on request line, URI, or header field length. Servers receiving request-target longer than any URI they wish to parse MUST respond with 414 (URI Too Long).

Recipient MUST anticipate potentially large decimal numerals and prevent parsing errors due to integer conversion overflows.

## 2.4. Error Handling

Recipient MUST interpret received protocol elements per defined semantics and SHOULD respond with appropriate errors when syntax deviates from expectations.

Sender MUST NOT generate protocol elements not matching the corresponding ABNF grammar.

---

## 3.3. Connections, Clients, and Servers

HTTP is stateless. Server MUST NOT assume two requests on same connection are from same user agent unless connection is secured and specific to that agent.

## 3.7. Intermediaries

Three forms: proxy, gateway (reverse proxy), and tunnel.

All HTTP requirements applicable to origin server also apply to outbound communication of gateway.

Network intermediaries are indistinguishable from on-path attackers at protocol level, often introducing security flaws due to violating HTTP semantics.

---

## 5. Fields

### 5.1. Field Names

Field names are case-insensitive.

Proxy MUST forward unrecognized header fields unless listed in Connection header or proxy is configured to block them.

### 5.3. Field Order

Order of same-name field lines is significant; proxy MUST NOT change their order when forwarding.

Sender MUST NOT generate multiple field lines with same name unless field allows comma-separated recombination.

Server MUST NOT apply request to target until it receives entire header section — later headers may include conditionals, credentials, or misleading duplicate fields.

### 5.4. Field Limits

Server receiving header field line or value larger than it wishes to process MUST respond with appropriate 4xx. Ignoring such fields increases vulnerability to request smuggling.

### 5.5. Field Values

Field values containing CR, LF, or NUL are invalid. Recipient MUST either reject message or replace each with SP before processing or forwarding.

---

## 6.1. Framing and Completeness

Each major HTTP version defines its own message framing mechanism determining beginning and end of each message.

---

## 7. Routing HTTP Messages

### 7.2. Host and :authority

"Host" header provides host and port from target URI.

**Security:** Host information acts as application-level routing mechanism and is frequent target for malware seeking to poison shared cache or redirect to unintended server. Interception proxies are particularly vulnerable if they rely on Host for routing without verifying the connection targets a valid IP.

### 7.4. Rejecting Misdirected Requests

If Host header differs from connection's host or port, this may indicate bypass attempt, non-public content access, or cache poisoning.

Unless connection is from trusted gateway, origin server MUST reject requests where scheme-specific requirements aren't met.

421 (Misdirected Request) — server rejected request as misdirected.

### 7.6. Message Forwarding

Intermediary not acting as tunnel MUST implement Connection header field and exclude intended-for-incoming-connection fields from forwarding.

Intermediary MUST NOT forward message to itself unless protected from infinite request loop.

#### 7.6.1. Connection

Intermediaries MUST parse Connection header before forwarding; remove header fields named in Connection, then remove Connection itself.

SHOULD remove before forwarding: `Proxy-Connection`, `Keep-Alive`, `TE`, `Transfer-Encoding`, `Upgrade`

### 7.7. Message Transformations

Proxy MUST NOT modify `absolute-path` and `query` parts of received target URI when forwarding.

Proxy MUST NOT transform content of response with `no-transform` cache directive.

### 7.8. Upgrade

Upgrade provides mechanism for transitioning from HTTP/1.1 to another protocol on same connection (e.g., WebSocket).

Server sending 101 MUST include Upgrade header indicating new protocol. MUST NOT switch to protocol not indicated by client.

---

## 8.3. Content-Type

Sender generating message with content SHOULD include Content-Type. Sometimes incorrectly generated multiple times, causing interoperability and security issues.

**MIME sniffing** risks incorrect conclusions about data, exposing users to additional security risks (e.g., privilege escalation).

## 8.6. Content-Length

**Critical for security:** Content-Length used for message delimitation in HTTP/1.1 — field value impacts parsing by downstream recipients even when immediate connection is not HTTP/1.1. Inconsistent Content-Length may cause security failures via request smuggling or response splitting.

Sender MUST NOT forward message with Content-Length known to be incorrect.

Recipient of duplicate comma-separated identical Content-Length (e.g., `Content-Length: 42, 42`) MAY reject or replace with single instance.

Server MUST NOT send Content-Length in 1xx or 204 responses, or in 2xx response to CONNECT.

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

GET, HEAD, OPTIONS, TRACE are safe (read-only). Resource owner MUST disable unsafe actions when accessed via safe method.

#### 9.2.2. Idempotent Methods

PUT, DELETE, and safe methods are idempotent. Proxy MUST NOT automatically retry non-idempotent requests.

### 9.3. Method Definitions

**GET:** Content in GET has no defined semantics and may lead implementations to reject request due to request smuggling potential. Client SHOULD NOT generate content in GET unless targeting origin server that has indicated support.

**CONNECT:** Requests establishment of tunnel to server identified by target resource. Intended for proxies that can switch to being tunnels.

---

## 17. Security Considerations

### 17.2. Risks of Intermediaries

HTTP intermediaries are positioned for on-path attacks. Intermediaries with shared cache are especially vulnerable to cache poisoning.

### 17.3. Attacks Based on File and Path Names

Origin servers must avoid accessing names with special system significance when mapping target resource to files. `..` path traversal and OS-specific device names are common vectors.

### 17.4. Attacks Based on Command, Code, or Query Injection

Request data cannot be trusted. SQL injection through Host, Referer, and other headers is common.

### 17.5. Attacks via Protocol Element Length

Parsers vulnerable to long/slow data streams. Recipients should carefully limit processing of methods, status phrases, field names, numeric values, chunk lengths. Failure can result in arbitrary code execution via buffer or arithmetic overflows.

### 17.6. Attacks Using Shared-Dictionary Compression

BREACH-style attacks use compression size differences to reveal confidential information. Mitigation: disable compression on sensitive data, or separate sensitive data from attacker-controlled data.

### 17.10. Application Handling of Field Names

Field named `Transfer_Encoding` may be mapped to same variable as `Transfer-Encoding` by naive interfaces → potential request smuggling. Implementations SHOULD make field name mapping unambiguous for full range of potential octets.

### 17.15. Denial-of-Service Attacks Using Range

Unconstrained multiple range requests susceptible to DoS. Servers should ignore, coalesce, or reject egregious range requests.

### 17.16. Authentication Considerations

HTTP authentication does not define mechanism for maintaining credential confidentiality. Services requiring user authentication need secured connection before exchanging credentials.
