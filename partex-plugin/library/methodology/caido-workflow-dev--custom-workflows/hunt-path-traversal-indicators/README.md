# Path Traversal Indicators

**ID:** `hunt-path-traversal-indicators`
**Category:** File Handling
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies path traversal payloads in requests (raw `../`, URL-encoded, double-encoded, overlong UTF-8, semicolon bypass, null byte) and filesystem access indicators in responses (/etc/passwd content, Windows ini content, private keys, .git/config, absolute path disclosure, directory listings). Also detects file-accepting parameters (file=, path=, template=, include=), client-side path traversal surfaces in JavaScript (fetch/XHR/axios with template literals, string concatenation, jQuery AJAX, location-based sources, URL construction patterns), query parameter values reflected in URL path segments (CSPT source-to-sink correlation, inspired by Doyensec CSPTBurpExtension), response API URLs that embed request parameter values in paths, and known middleware bypass patterns (Tomcat `..;/`, ASP.NET cookieless sessions). References `skills/directory-traversal/` and `skills/client-side-path-traversal/`.

## Detection criteria

- Traversal sequences in URL or body: `../`, `..\\`, `%2e%2e%2f`, `%252e%252e`, `%c0%ae`, `%c0%af`, `..;/`, `....//`, `%00`
- File-accepting query parameters with path-like values: `file=`, `path=`, `template=`, `include=`, `page=`, `download=`
- PHP wrapper patterns in parameter values: `php://filter`, `data://`, `phar://`, `zip://`
- Response body containing `/etc/passwd` lines (`root:x:0:0:`), Windows ini markers, private key headers
- File operation errors: `FileNotFoundException`, `FileNotFoundError`, `Could not load file`, `No such file or directory`
- Absolute path disclosure: `/var/www/`, `/home/user/`, `C:\inetpub\`, `/srv/`
- Directory listing HTML: `Index of /`, `Directory listing for`
- JavaScript CSPT surfaces: fetch/axios/XHR with template literals or string concatenation, jQuery `$.ajax`/`$.get`/`$.post` with dynamic URLs, `window.location.*` or `URLSearchParams` values flowing into fetch calls, `new URL()` with variable paths, `document.URL`/`document.documentURI` in API calls
- Query parameter value reflected as a URL path segment (CSPT source→sink, adapted from Doyensec CSPTBurpExtension)
- Response body contains API URLs (`/api/...`, `/v1/...`) with request query parameter values embedded in the path
- Known bypass patterns in URL: `..;/` (Tomcat), `/(S(token))/` (ASP.NET), locale prefix double slashes

## Signal output

- **Title:** `DETECT: Path Traversal in Request (<type>)`, `DETECT: File-Accepting Parameter`, `DETECT: Filesystem Content in Response (<type>)`, `DETECT: Directory Listing Enabled`, `DETECT: Client-Side Path Traversal Surface`, `DETECT: Query Param Reflected in URL Path (CSPT)`, `DETECT: Response API URL Reflects Query Param (CSPT)`, `DETECT: Path Traversal Bypass Pattern in URL`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-path-traversal:<host>:<path>:<signal-slug>`

## False positive rate

**Low-Medium** — Traversal payloads in requests are definitive signals. Filesystem content detection (e.g., `/etc/passwd` format) is high-confidence. File-accepting parameters may flag benign file selection UIs. CSPT surface detection in JavaScript is lower confidence and requires manual verification of data flow.

## Next steps

- Confirm traversal by reading known files: `/etc/passwd`, `/etc/hosts`, `C:\Windows\win.ini`
- Test encoding bypasses: double-encode, overlong UTF-8, mixed separators, null bytes
- For Tomcat: test `..;/` to bypass path-based ACLs to reach `/manager/html`
- For CSPT surfaces: trace data flow from URL parameter to fetch path interpolation
- For param-in-path reflections: inject `../` traversal sequences into the reflected parameter to traverse API endpoints
- For response API URL reflections: manipulate the source parameter to redirect server-side API path construction
- For directory listings: enumerate exposed files for sensitive data

## Community workflow overlap

None — no community workflows cover path traversal detection.
