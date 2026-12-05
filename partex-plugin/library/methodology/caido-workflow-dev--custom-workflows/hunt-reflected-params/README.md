# Reflected Parameter Detector

**ID:** `hunt-reflected-params`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies request parameters (query string and POST form-urlencoded) whose values appear verbatim in the HTML response body. This is a strong precursor signal for reflected XSS -- if user-controlled input is echoed back without encoding, injection payloads may execute in the browser. Filters out numeric values, short strings (< 4 chars), and common words to reduce noise. Reports the HTML context (attribute, tag, or body) where the reflection occurs. References `skills/xss-injection/`.

## Detection criteria

- **Query parameters:** Parses `?key=value` pairs from the request URL
- **POST parameters:** Parses `key=value` pairs from form-urlencoded request bodies
- **Value filters:** Skips empty values, values shorter than 4 characters, purely numeric values, and common English words / language constants (the, a, true, false, null, undefined, etc.)
- **Reflection check:** URL-decodes the parameter value and checks if it appears verbatim anywhere in the response body
- **Content-type guard:** Only inspects `text/html` responses
- **Body size guard:** Skips responses larger than 500 KB
- **Rate limit:** Maximum 5 findings per request to avoid flooding

## Signal output

- **Title:** `DETECT: Reflected Parameter`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-reflected-params:<host>:<path>:<paramName>`

## False positive rate

**Medium** -- some parameter values may naturally appear in the page content (e.g., search terms displayed in headings, product names in breadcrumbs). The common-word and length filters reduce noise significantly. Manual verification is needed to confirm whether the reflection is in an injectable context.

## Next steps

- Identify the exact HTML context (attribute value, tag body, script block, comment) where the value is reflected
- Attempt XSS injection with context-appropriate payloads: `<script>alert(1)</script>`, `" onmouseover="alert(1)`, `javascript:alert(1)`
- Test for encoding bypass: double encoding, mixed case, alternative event handlers
- Check if WAF or CSP blocks execution and attempt bypass techniques
- Verify whether the reflection persists across sessions (stored vs reflected)

## Community workflow overlap

Complements OWASP Top 25 community workflows which detect parameter name presence in responses. This workflow goes further by checking whether the actual parameter **value** is reflected, providing a more precise signal for XSS testing.
