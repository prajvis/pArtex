# FFUF Authenticated Fuzzing (Raw Request Workflow)

`--request` flag accepts raw HTTP request file and replaces `FUZZ` (or custom keywords) inside it. This is cleanest way to fuzz authenticated endpoints — copying complex auth headers, cookies, CSRF tokens, and JSON bodies onto command line is brittle.

## Workflow

1. Capture full authenticated request from Caido / Burp / browser DevTools
2. Save as `req.txt`
3. Replace value(s) you want to fuzz with `FUZZ`
4. Run with `--request`

```bash
ffuf --request req.txt -w wordlist.txt -ac
```

## Example req.txt

```http
POST /api/v1/users/FUZZ HTTP/1.1
Host: target.com
User-Agent: Mozilla/5.0
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
Cookie: session=abc123; csrftoken=def456
Content-Type: application/json
Content-Length: 27

{"action":"view","id":"1"}
```

## Common Patterns

### IDOR ID enumeration (auth required)

```bash
ffuf --request req.txt -w numbers.txt -ac -mc 200 -fw 100-200
```

### API endpoint discovery (auth required)

```bash
ffuf --request req.txt -w api-endpoints.txt -ac -mc 200,201 -o results.json
```

### Multiple FUZZ positions

```bash
ffuf --request req.txt -w endpoints.txt:ENDPOINT -w ids.txt:ID -mode pitchfork -ac
```

### Raw request over HTTPS

`--request-proto https` (defaults to https for `https://` schemes; set explicitly when capturing from non-TLS sources or when ffuf misinterprets file).

## Tips

- FUZZ can appear in path, headers, AND body simultaneously
- Always include `-ac` for authenticated fuzzing — auth-gated 404 and "object not found" responses produce lot of noise
- Use `-replay-proxy http://127.0.0.1:8080` to send only matching requests to Caido for evidence/replay
- For CSRF-protected sites: capture fresh request per session; tokens expire
- Pre-built request templates for JWT / OAuth / session cookie / API-key auth: see `resources/REQUEST_TEMPLATES.md`
