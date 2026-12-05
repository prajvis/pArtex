# SSRF Parameter Mapper

**ID:** `hunt-ssrf-parameter-mapper`
**Category:** SSRF & Request Manipulation
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies parameters in query strings and POST bodies (form-urlencoded and JSON) whose values look like URLs or whose names suggest URL-accepting functionality. Unlike gap-sus-params which flags known SSRF parameter names, this workflow focuses on detecting when parameter values contain URL-like patterns (`http://`, `https://`, `//`, `ftp://`, or domain-like strings) regardless of the parameter name, and scores higher when both the name and value match. See `skills/server-side-request-forgery/`.

## Detection criteria

- Query parameters and POST body parameters (form-urlencoded and JSON) scanned for URL-like values
- Values matching `http://`, `https://`, `//`, `ftp://` prefixes or domain-like patterns
- Known SSRF parameter names: `url`, `uri`, `path`, `dest`, `destination`, `redirect`, `callback`, `fetch`, `load`, `file`, `src`, `source`, `feed`, `webhook`, `endpoint`, `target`, `proxy`, `forward`, `host`, `site`, `domain`, `img`, `image_url`, `next`, `continue`, `go`, `link`, etc.
- Higher confidence when both parameter name AND value match (name suggests URL + value is a URL)
- Parameters with only a known SSRF name but no URL-like value are skipped (gap-sus-params covers that)

## Signal output

- **Title:** `DETECT: SSRF Parameter (<param-name>)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-ssrf-param:<host>:<param-name>`

## False positive rate

**Medium** — URL-like parameter values are common in legitimate functionality (webhooks, OAuth callbacks, image URLs). The high-confidence signal (name + value match) is more reliable. Manual verification with out-of-band interaction testing is required to confirm exploitability.

## Next steps

Test identified parameters with out-of-band interaction payloads (Burp Collaborator, interactsh) to confirm server-side request capability. Try internal IP ranges (127.0.0.1, 169.254.169.254, 10.x.x.x) and cloud metadata endpoints. Check for protocol smuggling (gopher://, dict://, file://).

## Community workflow overlap

**gap-sus-params** — The community workflow flags requests containing known SSRF parameter names from a curated list. This workflow complements it by detecting when parameter values actually contain URL-like content, regardless of the parameter name, providing a value-based signal rather than a name-based one.
