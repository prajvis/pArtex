# Client-Side Path Traversal to CSRF (CSPT2CSRF)

CSPT: JS constructs backend API URLs from unsanitized user input → path traversal redirects authenticated requests to unintended endpoints. When redirected request is state-changing = CSPT2CSRF.

**Key distinction:** Request originates from **same site** — SameSite=Lax and Strict DO NOT protect. App's own JS generates request with valid CSRF tokens and session cookies.

---

## Variant 1: URL Parameter → Unintended Endpoint

Normal: `POST /invite/123456789/check`

Traversal:
```
https://example.com/signup/invite?email=foo@bar.com&inviteCode=123456789/../../../cards/123e4567-e89b-42d3-a456-556642440000/cancel?a=
```

`?a=` neutralizes trailing `/check` → becomes ignored query param.

Result:
```http
POST /cards/123e4567-e89b-42d3-a456-556642440000/cancel?a=/check HTTP/1.1
X-Xsrf-Token: MY-CSRF-TOKEN
```

**Privilege escalation variant:**
```
inviteCode=123456789/../../../admin/whitelist-email?a=
```
Super-admin clicks → whitelists attacker.

### `?a=` suffix-neutralization trick

Vectors that append fixed suffix (`/check`, `/validate`, `/confirm`): `?a=` converts it to ignored query param. Most endpoints ignore unknown params.

### Compatible POST sink requirements

1. Accepts POST
2. Tolerates extra body params OR format matches CSPT output
3. Appended suffix neutralizable via `?a=`
4. Performs state-changing action

Best candidates: empty-body endpoints, endpoints accepting `{"email":"..."}`, endpoints ignoring unknown JSON fields.

---

## Variant 2: GET-to-POST CSPT Chain (Zero-Interaction)

**1st primitive (GET CSPT2CSRF):** `id` in URL → GET to API → fetches JSON; attacker controls fetched JSON.

**2nd primitive (POST CSPT2CSRF):** `id` field from JSON response → POST state-changing action; traversal in `id` redirects POST.

**Chain:**
1. Attacker uploads crafted JSON: `"id": "../../target/endpoint"`
2. Victim loads page → GET CSPT fetches attacker's file
3. Frontend extracts `id`, constructs POST
4. Traversal redirects POST to sensitive endpoint
5. State change executes with victim's session + valid CSRF tokens — zero interaction

### Sources

| Source type | Example | Trigger |
|---|---|---|
| URL query parameter | `?id=value` | Page load / user action |
| URL fragment | `#value` | Page load |
| Path parameter | `/resource/value/details` | Navigation |
| Stored data (DB) | Value from upload/message/form | Zero-click on page view |

### Sinks

CSPT inherits original request's HTTP method, headers (auth cookies, CSRF tokens), body format.

---

## Variant 3: Route Parameter Injection → GraphQL Mutation via GET (`fixend` absorber)

```javascript
// Vulnerable pattern:
s = "?fields=" + ["id", "name", r].join()
function buildUrl(id) { return "https://graph.example.com/v2.4/" + id + s }
```

```
https://app.example.com/business/graphql%3Fq%3DMutation%20...%26fixend
```

After URL decode → `?fields=...` becomes part of `fixend` value, ignored by Graph API parser.

GraphQL GET mutations bypass CSRF. Victim clicks link → mutation executes with their access token.

---

## Discovery

### Caido HTTPQL filter

```javascript
request.path.cont:"<param_value_from_url>"
```

### Semgrep patterns

```yaml
rules:
  - id: cspt-fetch-template-literal
    pattern: fetch(`/api/${...}/${...}`)
  - id: cspt-axios-path-param
    pattern: axios.get(`/api/${$PARAM}/data`)
  - id: cspt-xhr-string-concat
    pattern: |
      $XHR.open($METHOD, '/path/' + $INPUT + '/' + ...)
```

### Manual recon

1. Identify SPA route params used in API calls
2. Test path traversal: inject `../` into params, observe backend URL in proxy
3. Map all API endpoints by HTTP method to find matching sinks
4. Check file upload/download as GET-sink gadgets — uploadable JSON with controlled fields
5. Look for GET-based mutations in Graph API or REST
6. Test `?a=` and `#` for suffix neutralization
7. Check stored data: DB values loaded by frontend JS

**Notes:**
- CSPT dismissed as low-impact but critical when chained to CSRF
- SameSite Lax/Strict DO NOT protect — request is same-origin
- Fix: sanitize input before URL construction; reject/strip `../`
