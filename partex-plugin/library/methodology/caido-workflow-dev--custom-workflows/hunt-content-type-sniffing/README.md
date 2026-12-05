# Content-Type Sniffing

**ID:** `hunt-content-type-sniffing`
**Category:** Headers & Security Configuration
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies responses missing `X-Content-Type-Options: nosniff` that serve user-uploaded or user-influenced content with generic content types. Without this header, browsers may sniff content as HTML, enabling stored XSS via MIME-type confusion. See `skills/xss-injection/`.

## Detection criteria

- Response missing `X-Content-Type-Options: nosniff`
- Content-Type is `text/plain` or `application/octet-stream` (generic, sniffable types)
- Path suggests user content: `/uploads/`, `/files/`, `/media/`, `/attachments/`
- Response contains HTML-like content (script, iframe, svg) with a non-HTML content-type

## Signal output

- **Title:** `DETECT: Content-Type Sniffing on User Content Path` / `DETECT: Content-Type Sniffing Risk` / `DETECT: HTML in Non-HTML Response on Upload Path` / `DETECT: HTML Content in Non-HTML Response`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-content-sniffing:<host>:<path>:<slug>`

## False positive rate

**Low** -- High confidence when user content paths combine with generic content types. Medium confidence for generic paths without nosniff.

## Next steps

Upload a file with HTML/JavaScript content and a benign extension (.txt, .csv). Access it directly and verify if the browser renders it as HTML. Test with SVG files containing embedded JavaScript.

## Community workflow overlap

Complements `hunt-security-headers` which broadly checks for missing security headers.
