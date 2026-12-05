# URL Parser Differential Methodology

Systematic testing for CDN, WAF, reverse proxy, and application URL parser disagreements. When request passes through multiple layers, each layer parses URL independently. Disagreements between parsers create security gaps that bypass access controls, WAF rules, and routing decisions.

## Core Concept

Typical request path: **Client → CDN → WAF → Reverse Proxy → Application Server**

Each layer may:
- Decode URL encoding at different stages
- Normalize path traversal sequences differently
- Handle special characters (semicolons, null bytes, backslashes) according to its own rules
- Apply access control based on its own interpretation of path

If WAF sees benign path but application resolves it to protected resource, WAF is bypassed.

## Parser Components to Test

### Path Normalization
`/api/../admin` — does each layer resolve `..` before or after routing?
- WAF sees `/api/../admin` → matches `/api/` rule → allows
- Application resolves to `/admin` → serves protected content

Test: Request `/allowed-path/../protected-path` and observe whether protected resource is returned.

### Double Encoding
`%252e%252e%252fadmin` (double-encoded `../admin`)
- WAF sees `%2e%2e%2f` (single decode) — not path traversal
- Application decodes twice → `../admin`

Test: Double-encode path traversal characters and compare responses to single-encoded and plaintext versions.

### Semicolon Path Parameters
`/admin;.css` or `/admin;foo=bar`
- Tomcat, Spring, and some Java servers treat `;` as path parameter separator, stripping everything after it for routing. Request routes to `/admin`.
- WAF or CDN may see `.css` extension and classify this as static asset request, skipping inspection or routing to static file handler.

Test: Append `;.css`, `;.js`, `;.png` to protected paths. Also test `/protected;/allowed` to see if semicolon causes path truncation.

### Null Byte Injection
`/admin%00.css`
- Some parsers (especially C-based) truncate at null byte → `/admin`
- Others include null byte or reject request

Test: Insert `%00` before file extensions on protected paths.

### Unicode Normalization
Fullwidth characters that normalize to ASCII equivalents:
- `%EF%BC%8F` = fullwidth solidus (/) — may normalize to `/` by application but not by WAF
- `%EF%BC%AE` = fullwidth Latin capital letter N
- Overlong UTF-8 sequences: `%C0%AF` = overlong encoding of `/`

Test: Replace path separators and key characters with Unicode equivalents.

### Fragment Handling
`#` in URL — proxies should strip fragments, but:
- `%23` (URL-encoded `#`) persists through some layers as literal character
- One layer may treat `%23` as fragment marker, another as literal

Test: Insert `%23` in paths to see if it causes routing divergence.

### Backslash as Path Separator
`\admin\panel` or `%5Cadmin%5Cpanel`
- IIS and Windows-based servers treat `\` as path separator (equivalent to `/`)
- Unix-based proxies and WAFs treat `\` as regular character

Test: Replace `/` with `\` or `%5C` on paths behind Windows backend but Unix-based proxy.

### Path Merging (Double Slash)
`//admin` or `///admin`
- Some normalizers collapse `//` to `/`
- Others preserve double slashes, which may match different route

Test: Request protected paths with varying numbers of leading slashes.

### Case Sensitivity
`/Admin` vs `/admin` vs `/ADMIN`
- WAF rules may be case-insensitive but backend is case-sensitive (or vice versa)
- IIS is case-insensitive; most Unix backends are case-sensitive

Test: Vary case of protected path components.

### Trailing Characters
- `/admin.` (trailing dot) — some file systems ignore trailing dots
- `/admin/` (trailing slash) — may route to different handler than `/admin`
- `/admin?` (empty query string) — may be parsed differently by some routers
- `/admin%20` (trailing space) — Windows NTFS ignores trailing spaces

Test: Append each trailing character to protected paths.

## Systematic Testing Methodology

### Step 1: Identify Layer Stack
Determine which components are in request path:
- **CDN**: Cloudflare (`cf-ray`), Akamai (`X-Akamai-*`), CloudFront (`x-amz-cf-id`), Fastly (`X-Served-By`)
- **WAF**: AWS WAF, Cloudflare WAF, Imperva, F5 ASM — check for WAF-specific block pages
- **Reverse Proxy**: Nginx (`server: nginx`), Apache (`server: Apache`), HAProxy (`Via`), Envoy
- **Application Server**: Tomcat, Express.js, Django, Flask, Spring, IIS, ASP.NET

### Step 2: Map Access-Controlled Paths
- Request common protected paths: `/admin`, `/internal`, `/api/admin`, `/debug`, `/metrics`
- Record 403/401 responses and layer returning them (proxy vs application)
- Note whether error page is from WAF, proxy, or application — this reveals where ACL is enforced

### Step 3: Test All Parser Differentials
For each protected path, systematically apply:
1. Path traversal: `/allowed/../protected`
2. Double encoding: `%252f` for `/`, `%252e` for `.`
3. Semicolon: `/protected;.css`, `/protected;/allowed`
4. Null byte: `/protected%00.css`
5. Unicode: fullwidth characters, overlong UTF-8
6. Backslash: `%5C` substitution for `/`
7. Double slash: `//protected`
8. Case variation: `/Protected`, `/PROTECTED`
9. Trailing characters: `/protected.`, `/protected/`, `/protected%20`

### Step 4: Build Parser Profiles
Record how each layer handles each technique:
- Does response change? (200 instead of 403)
- Does error source change? (WAF block page disappears but app returns 403)
- Do response headers reveal which layer processed request?

### Step 5: Combine Differentials
Chain multiple techniques when single techniques don't work:
- Double-encoded semicolon path parameter: `%253b.css`
- Unicode path traversal with double encoding
- Backslash + case variation: `%5CAdmin`

## Common Vulnerable Stacks

| Proxy | Backend | Technique |
|-------|---------|-----------|
| Nginx | Tomcat | Semicolon stripping + path parameter interpretation |
| Cloudflare | Apache | Double encoding of path traversal |
| AWS ALB | Express.js | URL decoding differences |
| HAProxy | Django | Trailing slash redirect exploitation |
| Akamai | IIS | Backslash path separator handling |
| Nginx | Spring Boot | Semicolon path parameter + `%0a` newline injection |
| Cloudflare WAF | Node.js | HTTP/1.1 header line folding (`\x09` continuation) |

## Tools

- **bypass-url-parser**: Automated URL normalization testing across proxy/app combinations
- **Burp Suite**: Intruder with URL encoding variations; use "URL-encoded characters" payload processing rule
- **ffuf**: Fuzz protected paths with wordlist of parser differential payloads
- **Param Miner** (Burp extension): Discovers unkeyed inputs that may be parsed differently by each layer
