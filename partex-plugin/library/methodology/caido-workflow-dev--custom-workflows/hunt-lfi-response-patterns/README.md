# LFI / File Inclusion Response Patterns

**ID:** `hunt-lfi-response-patterns`
**Category:** File Handling
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies local file inclusion (LFI) and file inclusion vulnerability indicators across multiple attack vectors. Detects PHP file operation errors (include, require, file_get_contents, iconv, open_basedir), PHP source code disclosure in non-PHP responses, server configuration file contents (MySQL configs, Apache directives, .NET connection strings, Django settings, JDBC URLs), PHP stream wrapper patterns in requests (php://filter, data://, phar://, zip://), PDF generation endpoints (with library fingerprinting for mPDF/dompdf/PD4ML/wkhtmltopdf), SCSS/SASS compiler errors that may leak file contents, CFML admin paths, document conversion endpoints, base64-encoded file content in JSON responses, and PHP serialized session data indicating session file inclusion. References `skills/file-inclusion/`.

## Detection criteria

- PHP file inclusion error messages: `Warning: include()`, `Failed opening`, `open_basedir restriction`, `iconv(): Detected an illegal character`
- PHP source code (`<?php`) appearing in non-PHP/HTML content types
- Server config content: MySQL password blocks, Apache ServerRoot/DocumentRoot, .NET connectionStrings, Django DATABASES, JDBC URLs
- PHP wrappers in request: `php://filter`, `php://input`, `data://`, `phar://`, `zip://`, `expect://`, `convert.base64-encode`, `convert.iconv`
- PDF export endpoints: `Content-Type: application/pdf`, `?format=pdf`, `/export`, `/generate-pdf` paths
- PDF library fingerprints in response: mPDF, dompdf, PD4ML, wkhtmltopdf
- SCSS/SASS compiler errors: `Error: Invalid CSS after`, `SassError`
- CFML admin paths: `/lucee/`, `/railo/`, `/cfide/`, `/cf_scripts/`
- Document conversion endpoints accepting office file uploads
- Base64 blobs in JSON responses decoding to file-like content
- PHP serialized session format: `key|s:N:"value";`

## Signal output

- **Title:** `DETECT: PHP File Inclusion Error (<type>)`, `DETECT: PHP Source Code Disclosure`, `DETECT: Configuration File Content (<type>)`, `DETECT: PHP Wrapper in Request (<type>)`, `DETECT: PDF Generation Endpoint`, `DETECT: SCSS/SASS Compiler Error`, `DETECT: CFML Admin/Debug Path Accessible`, `DETECT: Document Conversion Endpoint`, `DETECT: Base64-Encoded File Content in Response`, `DETECT: PHP Serialized Session Data in Response`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-lfi-response:<host>:<path>:<signal-slug>`

## False positive rate

**Low** — PHP error messages and source disclosure are definitive indicators. Configuration file content patterns are highly specific. PHP wrappers in requests are definitive attack surface signals. PDF library fingerprinting may produce informational signals on legitimate PDF generation endpoints that are not exploitable.

## Next steps

- For PHP errors: test `php://filter/convert.base64-encode/resource=` for arbitrary file read
- For iconv errors: use PHP filter chain oracle technique (CVE-2024-2961) for blind file read
- For PDF endpoints: inject HTML templates with `<annotation>`, `@font-face`, SSRF payloads
- For SCSS errors: inject `@import "/etc/passwd"` directive
- For session data: poison session with PHP code, then include session file for RCE
- For config disclosure: extract credentials and connection strings for lateral movement

## Community workflow overlap

None — no community workflows cover LFI/file inclusion detection.
