# DOM Clobbering Surface

**ID:** `hunt-dom-clobbering-surface`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies DOM clobbering attack surface in HTML responses by detecting clobberable id/name attributes on vulnerable HTML elements, DOMPurify sanitizer presence, DOM global variable access patterns, postMessage handlers writing to innerHTML sinks, HTML injection points via POST parameters, and strict-dynamic CSP configurations that DOM clobbering can bypass.

## Detection criteria

- Clobberable `id` or `name` attributes on `<a>`, `<form>`, `<img>`, `<input>`, `<embed>`, `<object>` tags in HTML responses
- DOMPurify sanitizer presence (`dompurify` or `purify.min.js` in response body)
- DOM global variable access patterns: `window.X.src`, `window.X.href`, `document.X.innerHTML`, `document.X.url`
- Combined presence of `addEventListener`, `message`, and `innerHTML` in the response (postMessage + innerHTML sink)
- POST requests with content-related parameters (`content`, `body`, `text`, `comment`, `bio`, `description`, `message`) returning HTML responses
- Content-Security-Policy with `strict-dynamic` and `nonce-` directives

## Signal output

- **Title:** `DETECT: DOM Clobbering -- Clobberable id/name Attributes`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-dom-clobbering-surface:<host>:<path>:<slug>`

## False positive rate

Medium

## Next steps

- Inject HTML elements with crafted `id` and `name` attributes to override DOM global properties
- Test DOMPurify bypass by injecting sanitizer-safe elements with clobbering attributes
- Exploit postMessage + innerHTML sinks by combining DOM clobbering with cross-origin message injection
- Target `window.X.src` and `window.X.href` access patterns to redirect script or resource loads
- Verify if strict-dynamic CSP can be bypassed by clobbering trusted script references
