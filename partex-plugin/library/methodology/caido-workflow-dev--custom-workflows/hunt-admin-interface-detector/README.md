# Admin Interface Detector

**ID:** `hunt-admin-interface-detector`
**Category:** Access Control
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies admin and management interfaces, platform-specific admin endpoints, and privilege-related fields in API responses. Covers common admin paths (`/admin`, `/wp-admin`, `/phpmyadmin`, `/cpanel`, etc.), Spring Boot Actuator endpoints, ServiceNow processor interfaces, Joomla CVE-2023-23752 configuration disclosure, HTML pages with admin-related titles, and JSON responses containing privilege escalation fields (`isAdmin`, `is_staff`, `permissions`, etc.). See `skills/broken-access-control/`.

## Detection criteria

- Admin path segments (`/admin`, `/administrator`, `/management`, `/manager`, `/console`, `/dashboard`, `/control`, `/panel`, `/backstage`, `/staff`, `/backoffice`, `/sysadmin`, `/wp-admin`, `/wp-login`, `/phpmyadmin`, `/adminer`, `/cpanel`) returning 2xx/3xx or 405
- Spring Boot Actuator endpoints (`/actuator/*`) returning 2xx
- ServiceNow `xmlhttp.do` with `sysparm_processor` query parameter
- Joomla `/api/index.php/v1/config/application` returning 200 (CVE-2023-23752)
- HTML `<title>` containing admin keywords (admin, dashboard, control panel, management, etc.)
- JSON responses containing privilege fields: `isAdmin`, `is_admin`, `is_superuser`, `is_staff`, `userLevel`, `permissions`, `access_level`
- Binary content types and large responses (>500KB) are skipped

## Signal output

- **Title:** `DETECT: Admin Interface Path (<code>)` / `DETECT: Admin Endpoint Exists (405)` / `DETECT: Spring Boot Actuator Accessible` / `DETECT: ServiceNow Processor Endpoint` / `DETECT: Joomla Config Disclosure (CVE-2023-23752)` / `DETECT: Admin Interface Title (...)` / `DETECT: Privilege Fields in Response (...)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-admin-interface:<host>:<path>:<slug>`

## False positive rate

**Low-Medium** — Admin path detection relies on well-known path segments that have few legitimate non-admin uses. HTML title matching may flag marketing dashboards or user-facing "dashboard" pages. Privilege fields in JSON are a strong signal for access control testing but may be intentionally exposed read-only fields.

## Next steps

Attempt to access detected interfaces without authentication or with low-privilege credentials. Test for default credentials on known platforms (phpMyAdmin, Adminer, cPanel). For Actuator endpoints, enumerate all sub-paths especially `/env`, `/heapdump`, and `/configprops`. For privilege fields, test mass assignment by including modified values in write requests.

## Community workflow overlap

**gap-sus-params** — The community workflow flags suspicious parameters in requests. This workflow focuses on the response side: detecting admin interfaces by path, title, and exposed privilege fields, as well as platform-specific admin endpoints that gap-sus-params does not cover.
