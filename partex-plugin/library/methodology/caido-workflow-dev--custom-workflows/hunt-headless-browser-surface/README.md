# Headless Browser Surface

**ID:** `hunt-headless-browser-surface`
**Category:** Server-Side Request
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Identifies headless browser exploitation surface by detecting renderer signatures in responses, local file read indicators, HTML injection in render requests, PDF/screenshot export endpoints, link preview features with URL parameters, and exposed Chrome DevTools or Node.js inspector debug ports.

## Detection criteria

- Headless renderer signatures in response body: `wkhtmltopdf`, `PhantomJS`, `HeadlessChrome`, `PDFReactor`, `Prince`, `Puppeteer`, `Playwright`
- Local file read indicators in response: `/etc/passwd` patterns (`root:x:0:0`, `daemon:x:`), `/bin/bash` references, `PRIVATE KEY`, `BEGIN CERTIFICATE`, `DB_PASSWORD`, `AWS_SECRET`
- HTML tags (`<iframe`, `<img`, `<link`, `<script`, `<svg`, `<object`) in request body or query string on render paths (`/pdf`, `/print`, `/export`, `/render`, `/screenshot`, `/generate`, `/report`, `/invoice`, `/convert`, `/thumbnail`)
- PDF/screenshot export endpoints matching render path patterns with POST method or query parameters
- Link preview parameters (`url`, `link`, `preview`, `unfurl`, `fetch`, `embed`, `oembed`, `og_url`) on GET requests
- Exposed debug ports (9222 for Chrome DevTools Protocol, 9229 for Node.js inspector) returning 2xx/3xx responses

## Signal output

- **Title:** `DETECT: Headless Browser -- Renderer Signature (wkhtmltopdf)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-headless-browser-surface:<host>:<path>:<slug>`

## False positive rate

Low

## Next steps

- Inject `file:///etc/passwd` or `file:///proc/self/environ` URLs to test local file read via the renderer
- Test SSRF by injecting internal URLs or out-of-band callback URLs in render parameters
- Inject HTML payloads into render endpoints to trigger SSRF or local file exfiltration
- If debug ports are exposed, connect via Chrome DevTools Protocol for full browser control and RCE
- Test link preview features for SSRF by providing internal or cloud metadata URLs
