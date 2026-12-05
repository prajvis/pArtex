# Debug / Development Mode Indicator

**ID:** `hunt-debug-mode-indicator`
**Category:** Miscellaneous High-Value
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies debug and development mode indicators across multiple frameworks: Symfony profiler tokens (`X-Debug-Token`), PHP Debug Bar, Django `DEBUG=True` error pages, Spring Boot Actuator endpoints, Werkzeug interactive debugger, Express.js default error handlers with stack traces, ASP.NET custom errors disabled, Laravel Ignition debug pages, and framework version headers. These indicate production environments running with development settings that expose sensitive data and potentially enable RCE. See `skills/reverse-proxy-misconfiguration/`.

## Detection criteria

- `X-Debug-Token` / `X-Debug-Token-Link` headers (Symfony profiler)
- `phpdebugbar` / `PhpDebugBar` in response body
- Django DEBUG page signatures ("You're seeing this error because you have DEBUG = True")
- Spring Boot Actuator paths returning 200 (`/actuator/env`, `/actuator/heapdump`, etc.)
- Werkzeug `__debugger__` / `Werkzeug Debugger` in response body
- Express.js stack traces in error responses with `X-Powered-By: Express`
- ASP.NET `customErrors mode="Off"`
- Laravel Ignition error page with `Illuminate\` stack traces
- Debug headers: `X-AspNet-Version`, `X-SourceFiles`, `X-Runtime`
- `X-Powered-By: PHP/<version>` header

## Signal output

- **Title:** `DETECT: Symfony Debug Profiler Exposed` / `DETECT: Django DEBUG Mode Enabled` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-debug-mode:<host>:<path>:<slug>`

## False positive rate

**Low** — Debug mode indicators are highly specific. Symfony profiler tokens and Werkzeug debugger are definitive. The only false positive scenario is intentional staging environments accessible from the internet.

## Next steps

For Werkzeug: attempt to access the interactive console for RCE. For Actuator: enumerate all sub-endpoints, especially `/env` and `/heapdump`. For Symfony: access the profiler to dump session data and SQL queries. For Laravel: check for CVE-2021-3129 (Ignition RCE).

## Community workflow overlap

None — no community workflow covers debug mode detection.
