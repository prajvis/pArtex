# DOM Sink Collector

**ID:** `hunt-dom-sink-collector`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Scans JavaScript responses for dangerous DOM sinks paired with taint sources that indicate potential DOM-based XSS. Sinks include `innerHTML`, `outerHTML`, `document.write()`, `document.writeln()`, `.html()`, `eval()`, `Function()`, `setTimeout()` with string argument, `setInterval()` with string argument, `location.href =`, `location.assign()`, and `location.replace()`. Sources include `location.hash`, `location.search`, `location.href`, `document.referrer`, `window.name`, and `postMessage`. Flags any JavaScript response containing at least one sink and one source. References `skills/xss-injection/`.

## Detection criteria

- Response content-type must be `text/javascript`, `application/javascript`, or `application/x-javascript`
- Body must be under 500KB
- At least one dangerous DOM sink pattern must be present in the response body
- At least one taint source pattern must be present in the same response body
- Both conditions must be met simultaneously for a finding to be created

## Signal output

- **Title:** `DETECT: DOM Sink + Taint Source in JS`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-dom-sink-collector:<host>:<path>`

## False positive rate

**Medium** -- presence of sink and source patterns in the same file does not guarantee a connected data flow. Large JavaScript bundles may contain both patterns in unrelated code paths. Manual trace from source to sink is required to confirm exploitability.

## Next steps

- Trace data flow from each identified taint source to each DOM sink to confirm reachability
- Test with controlled input via `location.hash`, `location.search`, or `postMessage` to verify injection
- Check for sanitization or encoding between source and sink
- Use browser DevTools or DOM XSS testing tools (e.g., Dominator, Taint-CE) for dynamic confirmation
- Escalate confirmed flows as DOM XSS vulnerabilities

## Community workflow overlap

Complements **owasptop25** by analyzing JavaScript response bodies for DOM XSS sink/source patterns rather than scanning parameter names in URLs. owasptop25 focuses on reflected parameter detection while this workflow identifies client-side code-level DOM XSS indicators.
