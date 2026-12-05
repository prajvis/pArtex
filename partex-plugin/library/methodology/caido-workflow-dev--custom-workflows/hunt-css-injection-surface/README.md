# CSS Injection Surface

**ID:** `hunt-css-injection-surface`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies CSS injection attack surface by detecting style-related query parameters reflected in CSS contexts, @import url() directives, CSS-based data exfiltration patterns, PDF generator endpoints vulnerable to CSS SSRF, style-permissive Content Security Policies, and theme customization endpoints that accept CSS values.

## Detection criteria

- Style-related query parameters (`color`, `theme`, `font`, `background`, `style`, `css`) on HTML responses containing `<style>` tags or `style=` attributes
- `@import url()` directives in HTML, JavaScript, or CSS responses
- CSS data exfiltration pattern: `input[value^=...]` combined with `url()` in response body
- POST requests to PDF/export paths (`/pdf`, `/export`, `/report`, `/generate`, `/render`, `/print`)
- Style-permissive CSP: `script-src` defined but no `style-src` directive, or `style-src` allows `unsafe-inline`
- POST requests with theme/style fields (`color`, `theme`, `font`, `background`, `border`, `css`, `style`) in request body

## Signal output

- **Title:** `DETECT: CSS Injection -- Style Context Reflection (color, theme)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-css-injection-surface:<host>:<path>:<slug>`

## False positive rate

Medium

## Next steps

- Inject CSS payloads via style-related parameters to confirm injection into CSS context
- Test data exfiltration using attribute selectors with background url() callbacks
- Inject `@import url()` or `background: url()` in PDF generator endpoints for SSRF
- Exploit theme customization endpoints by injecting arbitrary CSS including exfiltration payloads
- Test `@font-face src` injection in PDF renderers for internal network access
