# Sensitive Data Sniffer

**ID:** `hunt-sensitive-data-sniffer`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies sensitive data leaked in HTTP responses: database connection strings (MySQL, PostgreSQL, MongoDB, Redis, AMQP, MSSQL), debug/test flags in JSON responses, AWS ARNs exposing account IDs, GCP/Firebase resource URLs, and CI/CD build system references in non-documentation contexts. See `skills/server-side-request-forgery/`.

## Detection criteria

- **db-connection**: `(mysql|postgresql|postgres|mongodb|redis|amqp|mssql)://` followed by 5-100 non-whitespace characters
- **debug-flags**: `"debug": true`, `"verbose": true`, `"test_mode": true` in JSON responses (application/json only)
- **aws-account-id**: `arn:aws:<service>:<region>:<12-digit-id>:`
- **gcp-firebase**: `*.firebaseio.com`, `*.firebaseapp.com`, `*.appspot.com`, `storage.googleapis.com`
- **build-artifact**: References to Jenkins, CircleCI, GitHub Actions, gitlab-ci, Dockerfile in non-documentation contexts
- Binary content types (image/*, audio/*, video/*, font/*) skipped

## Signal output

- **Title:** `DETECT: Database Connection String Exposed` / `DETECT: Debug/Test Flag Enabled in JSON Response` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-sensitive-data:<host>:<path>:<slug>`

## False positive rate

**Medium** -- Database connection strings and debug flags are high-confidence signals. Firebase/GCP URLs may appear in legitimate client-side configurations. Build artifact references use word-boundary matching but may match blog posts or changelogs (documentation contexts are excluded).

## Next steps

For connection strings: extract credentials and test database connectivity. For debug flags: probe for verbose error output and test-mode bypasses. For AWS ARNs: enumerate resources using the account ID. For Firebase: test `/.json` endpoint for unauthenticated read. For build artifacts: look for exposed CI/CD configs and pipeline secrets.

## Community workflow overlap

**leakz** -- Community workflow that detects some data leaks. This workflow adds database connection strings, debug flags, GCP/Firebase resources, and build artifact detection.
