# Tabnabbing Surface

**ID:** `hunt-tabnabbing-surface`
**Category:** XSS & Client-Side
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies reverse tabnabbing attack surface in HTML responses by detecting anchor tags with `target="_blank"` missing `rel="noopener"`, `window.open()` calls without the `noopener` feature, and user-generated content paths where attacker-controlled links can exploit the vulnerability. Reverse tabnabbing allows an opened page to redirect the opener tab via `window.opener.location` for phishing attacks.

## Detection criteria

- Anchor tags (`<a>`) with `target="_blank"` that do not include `rel="noopener"` or `rel="noreferrer noopener"`
- `window.open()` calls that do not include `noopener` in the features string
- User-generated content paths (`/comment`, `/post`, `/forum`, `/blog`, `/review`, `/profile`, `/message`, `/discuss`, `/thread`, `/reply`, `/feedback`, `/article`) combined with unsafe `target="_blank"` links
- Only scans HTML responses (content-type `text/html`) with 200 status codes

## Signal output

- **Title:** `DETECT: Tabnabbing Surface`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-tabnabbing-surface:<host>:<path>`

## False positive rate

Very low

## Next steps

- Verify that `window.opener` is accessible from pages opened via the flagged links
- Check whether `rel="noopener noreferrer"` is missing on user-controllable links in UGC areas
- Test by opening a link from the target page and confirming the opened page can execute `window.opener.location = 'https://evil.com'`
- For applications with login pages, demonstrate phishing impact by redirecting the opener to a fake login page
