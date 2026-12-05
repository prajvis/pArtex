# LDAP Injection Indicators

**ID:** `hunt-ldap-injection-indicators`
**Category:** Injection
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies LDAP injection attack surfaces and active exploitation indicators across request and response traffic. Detects LDAP error strings leaked to the client (invalid filter, bad search filter, LDAP_OPERATIONS_ERROR, LDAP_FILTER_ERROR, LDAP_INVALID_DN_SYNTAX, javax.naming exceptions, ldap_bind/ldap_search call exposure), LDAP protocol terms in responses (SearchRequest, SearchResultEntry), contextual error messages (size limit exceeded, protocol error alongside LDAP references), LDAP filter injection characters in LDAP-named parameters (username, uid, dn, cn, filter, search, group, member, ou, dc, ldap, base, scope, attrs), and LDAP-related endpoint paths (/ldap, /directory, /lookup). References `skills/ldap-injection/`.

## Detection criteria

- LDAP error messages: `invalid filter`, `bad search filter`, `LDAP server down`, `LDAP_OPERATIONS_ERROR`, `LDAP_FILTER_ERROR`, `LDAP_INVALID_DN_SYNTAX`, `Invalid DN syntax`, `Invalid LDAP filter`
- Java JNDI exceptions: `javax.naming.InvalidNameException`, `javax.naming.NamingException`, `javax.naming.directory.InvalidSearchFilterException`, `javax.naming.CommunicationException`
- C LDAP function exposure: `ldap_bind()`, `ldap_search()`, `ldap_search_ext()`
- LDAP protocol terms in response body: `SearchRequest`, `SearchResultEntry`
- Contextual errors (require "ldap" nearby): `size limit exceeded`, `protocol error`
- Injection characters (`*`, `)`, `(`, `|`, `&`) in parameters named: `username`, `user`, `uid`, `dn`, `cn`, `filter`, `search`, `group`, `member`, `ou`, `dc`, `ldap`, `base`, `scope`, `attrs`
- Endpoint paths matching: `/ldap`, `/directory`, `/lookup`

## Signal output

- **Title:** `DETECT: LDAP Error in Response (<type>)`, `DETECT: LDAP Protocol Term in Response (<type>)`, `DETECT: LDAP Size Limit Exceeded Error`, `DETECT: LDAP Protocol Error in Response`, `DETECT: LDAP Injection Characters in Parameter (<name>)`, `DETECT: LDAP-Related Endpoint Path (<path>)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-ldap-injection-indicators:<host>:<path>:<signal-slug>`

## False positive rate

**Low to Medium** — LDAP error strings and exception class names are highly specific. Java JNDI exception names are very unlikely to appear outside LDAP contexts. Injection characters in LDAP-named parameters are high-signal but may fire on legitimate search queries with wildcards. Path-based detection (`/directory`) is informational and low-confidence. Protocol term detection (SearchRequest) may produce medium-confidence signals.

## Next steps

- For LDAP errors: confirm error-based injection with `*)(uid=*))(|(uid=*` in the triggering parameter
- For authentication forms: test bypass with `admin)(&)` as username and any password
- For search endpoints: test enumeration with wildcard expansion `a*`, `b*`, ... `z*`
- For blind injection: infer results via response differences (content length, timing, error vs no error)
- For directory enumeration: extract `cn`, `mail`, `memberOf`, `userPassword` attributes

## Community workflow overlap

None — no community workflows target LDAP injection detection.
