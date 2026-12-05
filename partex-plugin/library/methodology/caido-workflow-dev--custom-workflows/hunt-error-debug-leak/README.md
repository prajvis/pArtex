# Error & Debug Information Leak

**ID:** `hunt-error-debug-leak`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies error messages and debug information leaked in HTTP responses: framework debug pages from Django, Rails, Werkzeug, Laravel, and Spring; environment variable dumps containing credentials; and internal file paths with line numbers from error stack traces. SQL error detection is handled separately by `hunt-sql-error-detector`.

## Detection criteria

- **framework-debug**: Django (`Using the URLconf defined in`), Rails (`ActionController::RoutingError`, `ActiveRecord::`), Werkzeug (`Werkzeug Debugger`), Laravel (`Whoops.*error`), Spring (`Whitelabel Error Page`)
- **env-dump**: 3+ of `DATABASE_URL=`, `SECRET_KEY=`, `API_KEY=`, `AWS_ACCESS_KEY_ID=`, `REDIS_URL=`, `SMTP_`, `DB_PASSWORD=`, `APP_SECRET=` in body
- **internal-path**: `/var/www/\w+`, `/home/\w+/`, `C:\(Users|inetpub)\` with line numbers nearby
- Evidence truncated to 200 characters
- Binary content types (image/*, audio/*, video/*, font/*) skipped

## Signal output

- **Title:** `DETECT: Framework Debug Page Exposed` / `DETECT: Environment Variable Dump in Response` / `DETECT: Internal File Path Leaked in Error`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-error-debug-leak:<host>:<path>:<slug>`

## False positive rate

**Low** -- Framework debug pages are highly specific. Environment dumps require 3+ tokens to trigger. Internal path detection requires line number proximity to reduce noise.

## Next steps

For framework debug pages: access debug consoles for RCE (Werkzeug), dump configuration (Django, Spring), or exploit known CVEs (Laravel Ignition). For env dumps: extract credentials and API keys. For internal paths: map the server filesystem for LFI/path traversal.

## Community workflow overlap

None -- no community workflow covers combined error and debug leak detection.
