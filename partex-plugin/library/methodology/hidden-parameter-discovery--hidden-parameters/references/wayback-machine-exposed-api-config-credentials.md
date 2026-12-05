# Wayback Machine Exposed API Config Endpoint with Credentials

Source: https://rashahacks.com/how-i-pwned-10-admin-panels-and-rewarded-8000/
Bounty: $5,000 + additional per panel

API config endpoint (`/api/v1/config`) returned credentials, accessible historically via Wayback Machine even though live returns 404. Archived credentials → admin panel → 10+ linked admin panels via SSO.

## Technique: Mining Wayback Machine

```bash
# Query CDX API for specific path
curl "https://web.archive.org/cdx/search/cdx?url=target.com/api/v1/config&output=json&fl=timestamp,statuscode,length"

# Check snapshot
curl "https://web.archive.org/web/20200101000000*/target.com/api/v1/config"

# waymore — Wayback CDX, Common Crawl, OTX, URLScan, VirusTotal
waymore -i target.com -mode U -oU urls.txt && grep -i "config\|setting\|credentials\|password\|secret" urls.txt
```

Config endpoints often leak:
```json
{
  "username": "admin",
  "password": "s3cr3t",
  "api_key": "xxx",
  "db_host": "internal.db.target.com",
  "admin_path": "/signin"
}
```

## Attack Flow

1. Extract all API endpoints from JS files
2. Note 404 endpoints — existed historically
3. Query Wayback Machine → archived responses w/ credentials
4. Use leaked credentials → admin panel at discovered path
5. Chain: one admin panel → linked apps via SSO → all related panels

## JS Source Mining

```bash
grep -oP '(api/[^"' ]+|/v[0-9]/[^"' ]+)' main.js
python3 relative-url-extractor.py https://target.com/static/main.js
```

## Sub-Subdomain Pattern

```
https://win.vulnerable.redacted.com/api/v1/config
https://app.vulnerable.redacted.com/api/v1/config
https://admin.vulnerable.redacted.com/api/v1/config
```

## SSO Pivot

Single admin panel w/ app-switching → compromising one grants access to all:
```
Panel A → authenticates → redirect to Panel B/C/D... with same session
```
Check for "Applications", "Products", "Switch App" menu items after login.

## Tools

```bash
waymore -i target.com -mode U -oU urls.txt
katana -u target.com -jc  # JS crawling
curl "https://web.archive.org/web/<timestamp>/<url>"
trufflehog filesystem ./js_files/
secretfinder -i https://target.com/main.js
```

## Impact

Leaked API credentials from archived endpoint → admin panel → lateral movement to 10 linked panels via SSO → full administrative access across entire app suite.
