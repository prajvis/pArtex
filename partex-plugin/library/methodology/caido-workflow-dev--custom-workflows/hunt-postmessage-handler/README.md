# postMessage Handler Scanner

**ID:** `hunt-postmessage-handler`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies JavaScript `addEventListener('message', ...)` and `onmessage =` handlers in JS and HTML responses, then checks whether `event.origin` (or `e.origin`, `evt.origin`, `msg.origin`) validation exists within a 30-line proximity window. Handlers without origin checks are flagged as high-confidence findings because any cross-origin window can inject arbitrary messages via `window.postMessage()`, potentially leading to DOM XSS or application logic abuse. Handlers with origin checks are noted at lower confidence for manual review of bypass potential. References `skills/xss-injection/`.

## Detection criteria

- **Content-type guard:** only scans responses with `javascript`, `ecmascript`, or `text/html` content types
- **Handler patterns:** `addEventListener('message'` / `addEventListener("message"`, `onmessage =` / `onmessage=`
- **Origin validation search:** checks 15 lines before and 15 lines after each handler for `event.origin`, `e.origin`, `evt.origin`, `msg.origin`, or `.origin` comparison operators
- **No origin check:** high-confidence finding — handler accepts messages from any origin
- **With origin check:** low-confidence finding — origin validation present but may be bypassable (indexOf, includes, weak regex)
- **Body size guard:** skips responses larger than 500KB

## Signal output

- **Title:** `DETECT: postMessage Handler Without Origin Check`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-postmessage-handler:<host>:<path>`

## False positive rate

**Low-Medium** — the handler pattern matching is precise (literal `addEventListener('message'` / `onmessage =`), but minified JavaScript may place origin checks outside the 30-line proximity window. HTML pages that include postMessage handlers for legitimate cross-origin communication (e.g., OAuth popups, iframe embeds) with proper origin validation will appear as low-confidence findings.

## Next steps

- For handlers without origin checks: craft a cross-origin page that opens or iframes the target and sends `postMessage` payloads to test for DOM XSS, data exfiltration, or state manipulation
- For handlers with origin checks: review the validation logic for bypasses — `indexOf` and `includes` checks can be defeated with subdomains (e.g., `evil.com.attacker.com`), and regex patterns without anchors may accept unexpected origins
- Check what the handler does with the received data — look for `innerHTML`, `eval`, `document.write`, `location`, or `src` assignments using message data

## Community workflow overlap

None — no community workflows cover postMessage handler detection with origin validation analysis.
