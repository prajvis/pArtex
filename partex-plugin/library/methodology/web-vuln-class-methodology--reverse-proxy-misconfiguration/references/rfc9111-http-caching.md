# RFC 9111 — HTTP Caching (Security-Focused Extract)

> Full specification: RFC 9111 (https://www.rfc-editor.org/rfc/rfc9111)
> Sections included: 1 (Introduction), 2 (Overview of Cache Operation), 3 (Storing Responses), 4 (Constructing Responses from Caches), 5 (Field Definitions), 6 (Relationship to Applications), 7 (Security Considerations)
> Sections omitted: 8 (IANA Considerations), 9 (References), Appendix (Collected ABNF), Appendix B (Changes from RFC 7234), Acknowledgements, Index

---

## 1. Introduction

HTTP "cache" is local store of response messages and subsystem that controls storage, retrieval, and deletion of messages in it. Cache stores cacheable responses to reduce response time and network bandwidth consumption on future equivalent requests.

"shared cache" stores responses for reuse by more than one user; usually deployed as part of intermediary. "private cache" is dedicated to single user; often deployed as component of user agent.

Fresh response can be reused without "validation" (checking with origin server). When cached response is not fresh, it may still be reusable if validation can freshen it or if origin is unavailable.

### 1.2.2. Delta Seconds

If cache receives delta-seconds value greater than greatest integer it can represent, or if any subsequent calculations overflow, cache MUST consider value to be 2147483648 (2^31) or greatest positive integer it can conveniently represent.

---

## 2. Overview of Cache Operation

"cache key" is composed from, at minimum, request method and target URI. Many HTTP caches in common use today only cache GET responses and therefore only use URI as cache key.

Cache may store multiple responses for request target subject to content negotiation, differentiating them by incorporating some of original request's header fields into cache key using information in Vary response header field.

Caches may incorporate additional material into cache key. For example, user agent caches may include referring site's identity, thereby "double keying" cache to avoid some privacy risks.

---

## 3. Storing Responses in Caches

Cache MUST NOT store response to request unless:

- request method is understood by cache
- response status code is final
- if response status code is 206 or 304, or must-understand directive is present: cache understands response status code
- no-store cache directive is not present in response
- if cache is shared: private response directive is either not present or allows shared cache to store modified response
- if cache is shared: Authorization header field is not present in request or response directive is present that explicitly allows shared caching
- response contains at least one of: public response directive, private response directive (if not shared), Expires header field, max-age response directive, s-maxage response directive (if shared), cache extension that allows caching, or status code defined as heuristically cacheable

### 3.1. Storing Header and Trailer Fields

Caches MUST include all received response header fields (including unrecognized ones) when storing response, with exceptions:

- Connection header field and fields listed in it (required to be removed before forwarding)
- Fields whose semantics require removal before forwarding
- no-cache and private directives can have arguments preventing storage of specific header fields
- Header fields specific to proxy cache uses when forwarding MUST NOT be stored unless cache incorporates proxy identity into cache key

Caches MUST NOT combine trailer fields with header fields.

### 3.2. Updating Stored Header Fields

When updating stored response header fields from another response, cache MUST add each header field, replacing existing values, with exceptions for:
- Fields excepted from storage
- Fields cache's stored response depends upon
- Fields automatically processed and removed by recipient
- Content-Length header field

### 3.3. Storing Incomplete Responses

Cache MAY store response that is not complete provided that stored response is recorded as being incomplete. Cache MUST NOT use incomplete response to answer requests unless response has been made complete or request is partial and specifies range wholly within incomplete response.

### 3.5. Storing Responses to Authenticated Requests

Shared cache MUST NOT use cached response to request with Authorization header field to satisfy any subsequent request unless response contains Cache-Control field with response directive that allows it to be stored by shared cache (must-revalidate, public, or s-maxage).

---

## 4. Constructing Responses from Caches

Cache MUST NOT reuse stored response unless:

- presented target URI and that of stored response match
- request method associated with stored response allows it for presented request
- request header fields nominated by stored response (via Vary, if any) match those presented
- stored response does not contain no-cache directive unless successfully validated
- stored response is fresh, allowed to be served stale, or successfully validated

When stored response is used without validation, cache MUST generate Age header field replacing any present in response.

Cache MUST write through requests with unsafe methods to origin server.

### 4.1. Calculating Cache Keys with Vary Header Field

Cache MUST NOT use stored response containing Vary header field without revalidation unless all presented request header fields nominated by Vary field value match those in original request.

Stored response with Vary header field value containing member "*" always fails to match.

### 4.2. Freshness

"fresh" response is one whose age has not yet exceeded its freshness lifetime. "stale" response is one where it has.

```
response_is_fresh = (freshness_lifetime > current_age)
```

#### 4.2.1. Calculating Freshness Lifetime

Evaluation order (first match):
1. If shared cache and s-maxage present: use its value
2. If max-age present: use its value
3. If Expires present: use its value minus Date header field value
4. Otherwise: no explicit expiration time; heuristic freshness may apply

When more than one value is present for given directive (e.g., two Expires lines or multiple max-age directives), either first occurrence should be used or response should be considered stale. If directives conflict (e.g., both max-age and no-cache), most restrictive should be honored. Responses with invalid freshness information should be considered stale.

#### 4.2.2. Calculating Heuristic Freshness

Cache MUST NOT use heuristics to determine freshness when explicit expiration time is present. Heuristics can only be used on responses whose status codes are defined as "heuristically cacheable" or marked as explicitly cacheable (e.g., with public response directive).

If response has Last-Modified header field, caches are encouraged to use heuristic expiration value that is no more than some fraction of interval since that time. Typical setting: 10%.

#### 4.2.3. Calculating Age

```
apparent_age = max(0, response_time - date_value);
response_delay = response_time - request_time;
corrected_age_value = age_value + response_delay;
corrected_initial_age = max(apparent_age, corrected_age_value);
resident_time = now - response_time;
current_age = corrected_initial_age + resident_time;
```

#### 4.2.4. Serving Stale Responses

Cache MUST NOT generate stale response if prohibited by explicit in-protocol directive (e.g., no-cache, must-revalidate, s-maxage, or proxy-revalidate response directives).

Cache MUST NOT generate stale response unless it is disconnected or doing so is explicitly permitted by client or origin server.

### 4.3. Validation

When cache cannot serve fresh response, it can use conditional request mechanism (If-None-Match, If-Modified-Since) to give next inbound server opportunity to choose valid stored response or replace it.

#### 4.3.1. Sending Validation Request

Cache:
- MUST send relevant entity tags (via If-Match, If-None-Match, or If-Range) if provided in stored response(s)
- SHOULD send Last-Modified value (via If-Modified-Since) if request is not for subrange and single stored response is being validated

#### 4.3.3. Handling Validation Response

- 304 (Not Modified): stored response can be updated and reused
- Full response (with content): none of stored responses are suitable; MUST use full response
- 5xx (Server Error): can forward this response or act as if server failed (serving stale if permitted)

### 4.4. Invalidating Stored Responses

Cache MUST invalidate target URI when it receives non-error status code in response to unsafe request method.

Cache MAY invalidate other URIs (e.g., Location and Content-Location) but MUST NOT trigger invalidation if origin of URI to be invalidated differs from that of target URI. This helps prevent denial-of-service attacks.

---

## 5. Field Definitions

### 5.1. Age

"Age" response header field conveys sender's estimate of time since response was generated or validated at origin server.

```
Age = delta-seconds
```

### 5.2. Cache-Control

Cache directives are unidirectional. Proxy MUST pass cache directives through in forwarded messages, regardless of their significance to that application.

```
Cache-Control   = #cache-directive
cache-directive = token [ "=" ( token / quoted-string ) ]
```

#### 5.2.1. Request Directives

These are advisory; caches MAY implement them but are not required to:

- **max-age**: client prefers response whose age <= specified seconds
- **max-stale**: client accepts response exceeding freshness lifetime (optionally by no more than specified seconds)
- **min-fresh**: client prefers response that will still be fresh for at least specified seconds
- **no-cache**: client prefers stored response not be used without successful origin validation
- **no-store**: cache MUST NOT store any part of request or response
- **no-transform**: client asks intermediaries to avoid transforming content
- **only-if-cached**: client only wishes to obtain stored response (504 if not available)

#### 5.2.2. Response Directives

Cache MUST obey these directives:

- **max-age**: response is stale after age > specified seconds
- **must-revalidate**: once stale, cache MUST NOT reuse without successful origin validation; MUST NOT be ignored even if disconnected
- **must-understand**: limits caching to caches that understand and conform to status code's requirements
- **no-cache** (unqualified): MUST NOT use to satisfy any request without forwarding for validation
- **no-cache** (qualified, with field names): MAY use if listed header fields are excluded or successfully revalidated
- **no-store**: MUST NOT store any part of request or response
- **no-transform**: intermediary MUST NOT transform content
- **private** (unqualified): shared cache MUST NOT store response
- **private** (qualified, with field names): shared cache MUST NOT store listed header fields but MAY store rest
- **proxy-revalidate**: once stale, shared cache MUST NOT reuse without successful origin validation
- **public**: cache MAY store even if otherwise prohibited; permits shared cache to reuse response to request containing Authorization
- **s-maxage**: for shared caches, overrides max-age and Expires; incorporates proxy-revalidate semantics

### 5.3. Expires

"Expires" response header field gives date/time after which response is considered stale.

```
Expires = HTTP-date
```

Cache recipient MUST interpret invalid date formats, especially value "0", as representing time in past (already expired).

If response includes Cache-Control with max-age, recipient MUST ignore Expires header field. If response includes s-maxage, shared cache recipient MUST ignore Expires.

### 5.4. Pragma

Deprecated. Was defined for HTTP/1.0 caches to specify "no-cache" requests before Cache-Control existed.

### 5.5. Warning

Obsoleted by this specification. Information it carried can be gleaned from other header fields such as Age.

---

## 6. Relationship to Applications and Other Caches

Requirements in this specification do not necessarily apply to how applications use data after retrieval from HTTP cache. History mechanisms can display previous representations even if expired.

When application caches data and does not make this apparent or easily controllable by user, it is strongly encouraged to define its operation for HTTP cache directives.

---

## 7. Security Considerations

Caches expose additional attack surface because cache contents persist after HTTP request is complete and represent attractive target for malicious exploitation.

Private caches can reconstruct user's activity. User agents should allow end users to control them (e.g., removing stored responses).

### 7.1. Cache Poisoning

"Cache poisoning" attacks happen when attacker uses implementation flaws, elevated privileges, or other techniques to insert response into cache. Especially effective when shared caches distribute malicious content to many clients.

One common attack vector: exploiting differences in message parsing on proxies and in user agents.

### 7.2. Timing Attacks

Cache use can "leak" information about which resources have been previously requested. Second site can attempt to load responses known to exist on first site; fast loading indicates user visited that site.

Mitigation: adding more information to cache key, such as identity of referring site ("double keying").

### 7.3. Caching of Sensitive Information

Implementation and deployment flaws can lead to caching of sensitive information (e.g., authentication credentials) exposing it to unauthorized parties.

Set-Cookie response header field does NOT inhibit caching. Cacheable response with Set-Cookie can be (and often is) used to satisfy subsequent requests. Servers that wish to control caching of these responses should emit appropriate Cache-Control response header fields.
