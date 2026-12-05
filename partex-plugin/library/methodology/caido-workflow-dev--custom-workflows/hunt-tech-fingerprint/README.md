# Technology Fingerprint

**ID:** `hunt-tech-fingerprint`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#22c55e`

## What it detects

Passively identifies server technologies, frameworks, and platforms from HTTP response headers, cookies, and HTML content. Creates a separate finding per technology per host to build a technology inventory. See `skills/sql-injection/`.

## Detection criteria

- **Server header:** Apache, nginx, IIS, Tomcat, Jetty, WildFly, Kestrel, Caddy, Gunicorn, uWSGI, Werkzeug, WEBrick
- **X-Powered-By:** PHP, Express, ASP.NET, Laravel, Django, Flask, Spring, Next.js
- **X-AspNet-Version / X-AspNetMvc-Version** headers
- **X-Generator:** WordPress, Drupal, Joomla, Ghost, Hugo, Jekyll
- **Framework cookies:** PHPSESSID (PHP), JSESSIONID (Java), ASP.NET_SessionId (ASP.NET), rack.session (Ruby), connect.sid (Express), laravel_session (Laravel), csrftoken (Django), _rails_session (Rails)
- **HTML meta generator** tag
- **GraphQL:** `<title>GraphiQL</title>` or `GraphQL Playground` in body

## Signal output

- **Title:** `DETECT: Technology Identified — <tech>`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-tech-fingerprint:<host>:<tech-slug>`

## False positive rate

**Very low** — Detections are based on exact header values and well-known cookie names. Meta generator tags are extracted verbatim from HTML.

## Next steps

Cross-reference detected versions with known CVEs. Use the technology inventory to select appropriate testing techniques and wordlists. Check for default credentials associated with detected platforms.

## Community workflow overlap

None.
