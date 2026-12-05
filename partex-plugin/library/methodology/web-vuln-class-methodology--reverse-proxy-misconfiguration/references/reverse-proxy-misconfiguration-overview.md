# Reverse Proxy Misconfiguration Overview

## What is Reverse Proxy Misconfiguration?

Misconfigurations in Nginx, Caddy, Apache, HAProxy leading to directory traversal, unauthorized access to internal resources, IP spoofing, or server-side template injection. Common vectors: `alias`, `root`, header trust, template directives.

## Attack Surface

- Nginx `alias` directives with off-by-slash errors
- Nginx `root` directives without root location block
- Caddy servers with `templates` directive processing untrusted input
- Any proxy trusting client-supplied IP headers (X-Forwarded-For, X-Real-IP, True-Client-IP)
- Proxy-to-backend path normalization mismatches

## Key Techniques

### HTTP Header Spoofing

Headers are regular HTTP headers — clients can set or override when proxies don't filter/validate.

**X-Forwarded-For** — originating client IP through proxy chain:

```
X-Forwarded-For: 2.21.213.225, 104.16.148.244, 184.25.37.3
```

Proper Nginx override: `proxy_set_header X-Forwarded-For $remote_addr;`

**X-Real-IP** — single IP (no chain), used by Nginx.

**True-Client-IP** — Akamai standard for original client IP.

If app trusts these for access control/rate limiting without proxy validation → IP spoof → bypass restrictions.

### Nginx Off-By-Slash

Location matching differs by trailing slash:
- `location /app/` — matches `/app/`, `/app/foo`, `/app/bar/123`
- `location /app` — matches `/app*` (e.g., `/application`, `/appfile`)

Vulnerable config (no trailing slash on location, but alias has trailing slash):

```nginx
location /styles {
  alias /path/css/;
}
```

`/styles../secret.txt` → `/path/css/../secret.txt` = `/path/secret.txt` → directory traversal.

### Nginx Missing Root Location

When `root` set globally but no `location /` block:

```nginx
server {
  root /etc/nginx;

  location /hello.txt {
    try_files $uri $uri/ =404;
    proxy_pass http://127.0.0.1:8080/;
  }
}
```

`/nginx.conf` → `/etc/nginx/nginx.conf` → server config exposed.

### Caddy Template Injection

`templates` directive processes Go template expressions in responses, including from untrusted input:

```
:80 {
    root * /
    templates
    respond "You came from {http.request.header.Referer}"
}
```

Attack:

```bash
curl -H 'Referer: {{readFile "etc/passwd"}}' http://localhost/
```

Available Caddy template payloads:

| Payload | Description |
|---------|-------------|
| `{{env "VAR_NAME"}}` | Read environment variable |
| `{{listFiles "/"}}` | List files in directory |
| `{{readFile "path/to/file"}}` | Read arbitrary file |

## Tools

| Tool | Description |
|------|-------------|
| [yandex/gixy](https://github.com/yandex/gixy) | Nginx configuration static analyzer |
| [MegaManSec/Gixy-Next](https://github.com/MegaManSec/Gixy-Next) | Python3 fork of gixy (actively maintained) |
| [shiblisec/Kyubi](https://github.com/shiblisec/Kyubi) | Nginx alias traversal misconfiguration scanner |
| [laluka/bypass-url-parser](https://github.com/laluka/bypass-url-parser) | Tests URL bypasses for 403-protected pages |

Usage:

```bash
bypass-url-parser -u "http://127.0.0.1/juicy_403_endpoint/" -s 8.8.8.8 -d
bypass-url-parser -u /path/urls -t 30 -T 5 -H "Cookie: me_iz=admin"
```

## Detection Methodology

1. Test Nginx alias traversal: find `location` + `alias` → try `/location../etc/passwd`
2. Check missing root location: request `/nginx.conf`, `/server.conf` against server root
3. Test header spoofing: set `X-Forwarded-For: 127.0.0.1` → check if access controls change
4. Caddy: inject Go template in headers/params (`{{7*7}}`, `{{readFile "/etc/passwd"}}`)
5. Run gixy/Gixy-Next for static Nginx config analysis
6. Use Kyubi for automated alias traversal detection

## Remediation

- Consistent trailing slashes in Nginx `location` and `alias` directives
- Define root `location /` block returning 404 or safe proxy
- Override client IP at proxy: `proxy_set_header X-Forwarded-For $remote_addr;`
- Disable Caddy `templates` on untrusted input or restrict template functions
- Run static analysis before deployment
- Allowlists for proxy-trusted IP ranges

## Key Takeaways

- Nginx `alias` missing trailing slash on `location` → directory traversal via `../`
- Global `root` without catch-all `location /` → server config file exposure
- Proxy forwarding client-supplied IP headers without overriding → IP spoof → ACL/rate-limit bypass
- Caddy `templates` + untrusted headers/params → arbitrary file read or env var disclosure
- Static analysis (gixy, Gixy-Next, Kyubi) catches many issues; supplement with manual header trust/path traversal testing
