# Prototype Pollution Gadget Scanner

**ID:** `hunt-prototype-pollution`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies JavaScript responses containing prototype pollution gadgets and vulnerable patterns. Scans for dangerous merge/extend functions (`_.merge`, `$.extend(true,`, `Object.assign`), custom recursive merge implementations, direct `__proto__` references (excluding guard checks), `constructor.prototype` access patterns, and vulnerable library versions (Lodash <4.17.21, jQuery <3.4.0, Handlebars <4.7.7, Merge <2.1.0). Only processes responses with JavaScript content-type. References `skills/prototype-pollution/`.

## Detection criteria

- **Lodash merge patterns:** `_.merge(`, `_.mergeWith(`, `_.defaultsDeep(`, `_.setWith(`, `_.set(`
- **jQuery deep extend:** `$.extend(true, ...)`, `jQuery.extend(true, ...)`
- **Object.assign:** `Object.assign(` as a shallow merge gadget entry point
- **Custom recursive merge:** Functions named `*merge*` containing `for...in` or `Object.keys` loops
- **Proto references:** `__proto__` in code (excluding hasOwnProperty guards)
- **Constructor prototype:** `constructor.prototype` access patterns
- **Vulnerable libraries:** Lodash <4.17.21, jQuery <3.4.0, Handlebars <4.7.7, Merge <2.1.0

## Signal output

- **Title:** `DETECT: Prototype Pollution Gadgets`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-prototype-pollution:<host>:<path>`

## False positive rate

**Medium** — merge/extend function calls are common in JavaScript and not all are exploitable. The scanner casts a wide net to surface potential gadgets for manual review. Vulnerable library version detection is high-confidence. The `__proto__` detection excludes guard patterns to reduce noise.

## Next steps

- Confirm gadget reachability: trace whether user-controlled input flows into the detected merge/extend function
- Test with `__proto__[polluted]=true` or `constructor[prototype][polluted]=true` via query parameters, JSON body, or URL hash fragments
- Check if polluted properties propagate to `Object.prototype` and affect application behaviour
- For vulnerable library versions: check if the application uses the vulnerable function (e.g., `_.merge` in Lodash <4.17.21)
- Escalate to XSS if a DOM sink (innerHTML, document.write, eval) consumes a pollutable property

## Community workflow overlap

None — no community workflows cover prototype pollution gadget detection in JavaScript responses.
