# Type Juggling Surface

**ID:** `hunt-type-juggling-surface`
**Category:** Authentication
**Kind:** Passive
**Colour:** `#a855f7`

## What it detects

Identifies PHP type juggling attack surface by detecting PHP stack indicators, JSON authentication endpoints with type-juggleable fields, hash comparison parameters, serialized PHP cookies with hash indicators, and PHP auth endpoint patterns where loose comparison bypass is likely.

## Detection criteria

- PHP stack detection via `X-Powered-By: PHP` header, `PHPSESSID` in cookies, `.php` file extension in path, or PHP framework signatures (`laravel_session`, `symfony`, `x-debug-token`, `ci_session`)
- JSON POST requests to auth endpoints (`/login`, `/auth`, `/verify`, `/authenticate`, `/signin`, `/check`, `/validate`, `/token`, `/session`, `/confirm`, `/reset`, `/recover`) with `application/json` content type containing juggleable fields (`password`, `token`, `code`, `hash`, `otp`, `pin`, `secret`, `key`, `answer`, `verification`)
- Hash-related parameters (`md5`, `sha1`, `sha256`, `hmac`, `hash`, `digest`, `checksum`, `signature`, `sig`) in POST request body or query string
- Long base64-encoded cookies (>40 chars) with hash/signature-related names (`hmac`, `hash`, `sig`, `token`, `session`, `auth`)
- POST requests to `.php` auth endpoints

## Signal output

- **Title:** `DETECT: JSON Auth Endpoint with Type-Juggleable Fields`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-type-juggling-surface:<host>:<path>:<slug>`

## False positive rate

Low

## Next steps

- Send `true`, `0`, `[]`, or `"0"` instead of string values for password and token fields to test loose comparison bypass
- Test magic hash values (e.g., `0e462097431906509019562988736854`) on hash comparison endpoints that evaluate to 0 in PHP loose comparison
- Switch Content-Type to `application/json` on form-based PHP auth endpoints and send type-juggled values
- Test serialized cookies by modifying the hash portion with type-juggled values
- Confirm PHP stack presence before escalating findings to high confidence
