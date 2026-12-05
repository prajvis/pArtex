# DOM XSS Source Catalog

Complete reference of user-controlled data entry points (sources) that can feed DOM XSS sinks. Each source describes how attacker-controlled data enters JavaScript execution context.

---

## URL-Based Sources

### location.href

- **Description**: Returns full URL of current page including protocol, host, path, query, and fragment
- **Common usage**: `var url = location.href; var param = url.split('?')[1];`
- **Exploitation constraints**: Entire URL is attacker-controlled when victim clicks crafted link. URL encoding applies to special characters in query string and fragment. Protocol, host, and path portions are harder to control on actual target domain (attacker controls query and fragment freely)
- **URL encoding behavior**: Browsers URL-encode characters in address bar, but `location.href` returns encoded form. Some sinks decode automatically (innerHTML), others do not (eval). Double-check whether `%3C` becomes `<` at sink

### location.search

- **Description**: Returns query string portion of URL, including leading `?`
- **Common usage**: `var qs = location.search; var params = new URLSearchParams(qs);`
- **Exploitation constraints**: Fully attacker-controlled via crafted URL. Limited by URL-encoding — browsers encode `<`, `>`, `"` in query string. If sink does not decode, HTML injection payloads fail unless application explicitly decodes (e.g., `decodeURIComponent`)
- **URL encoding behavior**: `location.search` returns raw encoded string as it appears in URL bar. `URLSearchParams.get()` automatically decodes percent-encoding, which can re-enable exploitation

### location.hash

- **Description**: Returns fragment identifier portion of URL, including leading `#`
- **Common usage**: `var hash = location.hash.slice(1); document.getElementById(hash).scrollIntoView();`
- **Exploitation constraints**: Fully attacker-controlled. Fragment is NOT sent to server, making this source invisible to server-side logging and WAFs. Browsers do NOT URL-encode most characters in fragment — `<`, `>`, `"`, `'` pass through unencoded in most browsers. This makes hash-based sources highest-priority target for DOM XSS
- **URL encoding behavior**: Chrome and Firefox preserve most characters unencoded in `location.hash`. Exception: spaces become `%20`. Always test specific browser behavior for your payload characters

### location.pathname

- **Description**: Returns path portion of URL (e.g., `/page/value`)
- **Common usage**: `var parts = location.pathname.split('/'); var id = parts[2];`
- **Exploitation constraints**: Path components are URL-encoded by browser. Exploitation requires application to decode path value before passing it to sink. Useful when application uses path-based routing and extracts segments as parameters
- **URL encoding behavior**: Browsers aggressively encode path components. `<` becomes `%3C`, `>` becomes `%3E`. Exploitation depends on explicit `decodeURIComponent` calls in application code

### document.URL

- **Description**: Returns full URL as string, equivalent to `location.href` usually
- **Common usage**: `var u = document.URL; if (u.indexOf('debug') > -1) { ... }`
- **Exploitation constraints**: Same as `location.href`. Older IE versions did not URL-encode fragment portion, which historically enabled easy DOM XSS. Modern browsers behave identically to `location.href`
- **URL encoding behavior**: Matches `location.href` encoding behavior in modern browsers

### document.documentURI

- **Description**: Returns document URI as string. For HTML documents, identical to `document.URL`
- **Common usage**: Rare in application code; occasionally seen in frameworks and libraries
- **Exploitation constraints**: Same as `document.URL`. Less commonly used, so less likely to appear in application code, but libraries may reference it
- **URL encoding behavior**: Same as `document.URL`

### document.baseURI

- **Description**: Returns base URI of document, which may differ from `document.URL` if `<base>` tag is present
- **Common usage**: `var base = document.baseURI; var apiUrl = base + '/api/endpoint';`
- **Exploitation constraints**: If no `<base>` tag exists, returns same as `document.URL`. If `<base>` tag is present, value may be attacker-influenced via HTML injection that sets base tag. Primarily interesting as secondary source after establishing HTML injection
- **URL encoding behavior**: Returns resolved base URL with standard encoding

---

## Referrer and Navigation Sources

### document.referrer

- **Description**: Returns URL of page that linked to current page
- **Common usage**: `var ref = document.referrer; document.getElementById('back').href = ref;`
- **Exploitation constraints**: Attacker-controlled when victim navigates from attacker-controlled page. `Referrer-Policy` header can restrict or empty this value. Attacker controls full referrer URL including path, query, and fragment of referring page. Requires two-step attack: victim visits attacker page, then navigates to target
- **URL encoding behavior**: Returns referrer URL as-is from browser. Encoding depends on how referring page's URL was constructed

---

## Cross-Origin Message Sources

### postMessage event.data

- **Description**: Data received via `window.postMessage()` API from another window or iframe
- **Common usage**: `window.addEventListener('message', function(e) { document.getElementById('output').innerHTML = e.data; });`
- **Exploitation constraints**: Attacker hosts page that opens or iframes target, then sends message via `postMessage`. Data payload is fully attacker-controlled with no encoding restrictions — can contain raw HTML, JavaScript, or any string. Critical question is whether message handler validates `event.origin`. Missing or weak origin checks make this exploitable
- **URL encoding behavior**: No encoding — `event.data` contains exact value passed by sender, which can be any serializable JavaScript value (string, object, array)

---

## Storage Sources

### localStorage.getItem / sessionStorage.getItem

- **Description**: Reads value previously stored in browser's local or session storage
- **Common usage**: `var prefs = localStorage.getItem('userPrefs'); container.innerHTML = prefs;`
- **Exploitation constraints**: Requires prior write to storage. Attacker must first find way to write to localStorage (e.g., via XSS on same origin, or via feature that stores user input). This makes storage sources second-order attack: step 1 writes payload, step 2 triggers read-to-sink path. Storage is same-origin scoped
- **URL encoding behavior**: No encoding — stored values are returned exactly as written

### document.cookie

- **Description**: Returns all cookies accessible to JavaScript for current document as semicolon-separated string
- **Common usage**: `var lang = document.cookie.match(/lang=([^;]+)/)[1]; document.title = lang;`
- **Exploitation constraints**: Attacker must can set cookie value. Possible via: cookie injection (CRLF injection in response headers), subdomain cookie setting (attacker-controlled subdomain writes cookie scoped to parent domain), or separate XSS. HttpOnly cookies are not accessible. This is second-order source requiring prior cookie-write primitive
- **URL encoding behavior**: Cookie values may or may not be URL-encoded depending on how application set them. `document.cookie` string returns raw values

---

## API Sources

### URLSearchParams

- **Description**: API for parsing and accessing URL query parameters
- **Common usage**: `var params = new URLSearchParams(location.search); var q = params.get('q');`
- **Exploitation constraints**: `URLSearchParams.get()` automatically decodes percent-encoded values. If application uses `URLSearchParams` to extract query parameter and passes decoded result to sink, exploitation is possible even though browser URL-encoded original input. This automatic decoding is key exploitation enabler
- **URL encoding behavior**: `.get()` returns decoded values — `%3Cscript%3E` becomes `<script>`. This is primary mechanism by which URL-encoded sources become exploitable

### history.state

- **Description**: Returns state object associated with current history entry, set by `pushState()` or `replaceState()`
- **Common usage**: `var state = history.state; if (state && state.message) { banner.innerHTML = state.message; }`
- **Exploitation constraints**: attacker must find way to set history state — typically via prior XSS, or by exploiting application logic that calls `pushState` with user-controlled data. Same-origin only. Less common as primary source, but valuable as part of multi-step chains
- **URL encoding behavior**: No encoding — state objects are returned as original JavaScript value

---

## Navigator Sources

### navigator.userAgent, navigator.language, navigator.platform

- **Description**: Browser-provided properties describing user agent, language preference, and platform
- **Common usage**: `document.getElementById('ua').innerHTML = navigator.userAgent;`
- **Exploitation constraints**: Limited attacker control. `navigator.userAgent` can be influenced via browser extensions or developer tools, but not by remote attacker without prior code execution. `navigator.language` is set by user's browser configuration. These are low-priority sources unless application processes them in unusual ways (e.g., custom user agent strings in embedded WebViews where host app sets UA)
- **URL encoding behavior**: No encoding — plain strings returned by browser

---

## window.name

- **Description**: string property of window object that persists across navigations within same tab
- **Common usage**: `var data = window.name; JSON.parse(data);`
- **Exploitation constraints**: Attacker sets `window.name` on their own page, then navigates victim to target. Target page reads `window.name` and gets attacker-controlled value. No size limit, no encoding restrictions, no origin check — any string can be passed. Historically used for cross-domain data transfer before postMessage existed. Modern applications rarely read `window.name`, but legacy code and frameworks may still reference it
- **URL encoding behavior**: No encoding — raw string, fully attacker-controlled content
