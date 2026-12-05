# Verb Tampering Surface

**ID:** `hunt-verb-tampering-surface`
**Category:** Request Manipulation (Derived)
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies HTTP verb tampering and method override attack surfaces. Detects HTTP method override headers in requests (`X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`) that indicate framework support for method spoofing. Flags `_method=` parameter usage in query strings and request bodies (Rails/Laravel method spoofing). Detects URL override headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`) indicating IIS/Symfony routing bypass potential. Identifies 405 Method Not Allowed responses on API paths and extracts the `Allow` header to map accessible methods. Flags `Allow` header responses listing dangerous write methods (PUT, DELETE, PATCH, TRACE). Detects CORS policies advertising write methods on endpoints that are only directly accessed via GET. References `skills/hidden-parameters/`.

## Detection criteria

- **Method override headers:** `X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method` present in request
- **_method= spoofing:** `_method=DELETE/PUT/PATCH` in query string or form body (Rails/Laravel)
- **URL override headers:** `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL` present in request
- **405 on API paths:** HTTP 405 on paths matching `/api/`, `/v1/`–`/v9/`, `/rest/`, `/graphql/`, `/rpc/`, `/service/`, `/endpoint/`
- **Allow header with dangerous methods:** `Allow:` header in non-405 response containing PUT, DELETE, PATCH, TRACE, or CONNECT
- **CORS write methods on read endpoints:** `Access-Control-Allow-Methods` including PUT/DELETE/PATCH on a GET request to a resource-like path

## Signal output

- **Title:** `DETECT: HTTP Method Override Header (<header-name>)`, `DETECT: _method= Parameter (Rails/Laravel Method Spoofing)`, `DETECT: URL Override Header (<header-name>)`, `DETECT: 405 Method Not Allowed on API Path`, `DETECT: Allow Header Lists Dangerous Methods`, `DETECT: CORS Exposes Write Methods on Read Endpoint`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-verb-tampering-surface:<host>:<path>:<signal-slug>`

## False positive rate

**Low for method override headers** — `X-HTTP-Method-Override` and `_method=` are only sent by intentional tooling or frameworks supporting method spoofing. **Low for 405 + Allow header** — definitive server communication of supported methods. **Medium for CORS write methods** — legitimate REST APIs correctly advertise PUT/DELETE in CORS; this signal requires review against authorization controls. **Medium for Allow header on OPTIONS** — many well-configured APIs correctly advertise write methods on OPTIONS responses without a security issue.

## Next steps

- For method override headers: replay the request with `X-HTTP-Method-Override: DELETE` / `PATCH` / `PUT` targeting admin or resource-modifying endpoints
- For `_method=`: test `_method=DELETE` on resource URLs to access method-restricted routes that lack authorization checks
- For `X-Original-URL`: inject `/admin`, `/internal`, or other path-ACL-restricted paths while the nominal URL stays accessible
- For 405 + Allow: try each method listed — especially DELETE and PATCH on resource IDs — without authentication or with low-privilege credentials
- For TRACE method in Allow: confirm XST (Cross-Site Tracing) by issuing a TRACE request and checking if credentials are echoed
- For CORS write methods: test cross-origin PUT/PATCH/DELETE to confirm whether the CORS policy grants real write access from untrusted origins

## Community workflow overlap

None — no community workflows detect method override headers, `_method=` spoofing, URL override headers, or method surface mapping from 405/Allow responses.
