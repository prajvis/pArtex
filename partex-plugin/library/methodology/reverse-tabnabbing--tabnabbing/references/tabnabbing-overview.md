# Tabnabbing (Reverse Tabnabbing) Overview

## What is Tabnabbing?

Reverse tabnabbing: page linked from target site rewrites original page via `window.opener`. When user clicks link opening in new tab (`target="_blank"`), new page gains reference to opener window and can redirect it to phishing page. User was originally on legitimate site — less likely to notice change and may enter credentials on attacker's page.

## Attack Surface

- Links with `target="_blank"` lacking `rel="noopener"`
- Forum posts, user-generated content with external links
- Social media embeds, comment sections, profile links
- Applications rendering user-controlled `<a>` tags

## Key Techniques

### Exploit Flow

1. Attacker posts link to site containing: `window.opener.location = "http://evil.com"`
2. Victim clicks link, opens in new tab.
3. JavaScript executes, redirecting background (original) tab to `evil.com`.
4. Victim switches back to original tab, sees login page (phishing), doesn't check address bar.
5. Victim enters credentials captured by attacker.

### Vulnerable Link Patterns

```html
<a href="..." target="_blank" rel="">
<a href="..." target="_blank">
```

Both vulnerable — first has empty `rel`, second omits it.

### Attacker Page Code

```javascript
window.opener.location = "http://evil.com";
```

## Tools

| Tool | Description |
|------|-------------|
| Caido HTTP History search | Search response bodies for `target="_blank"` |
| `curl -sI` / browser DevTools | Inspect rendered HTML for missing `rel` attributes |

## Detection Methodology

1. Search application HTML for links with `target="_blank"`.
2. Check if those links have `rel="noopener"` or `rel="noreferrer noopener"`.
3. Identify user-generated content areas where external links can be posted.
4. Test if `window.opener` accessible from linked page.

## Remediation

- Add `rel="noopener noreferrer"` to all `target="_blank"` links.
- Modern browsers (~2021+) set `noopener` by default, but don't rely on this for older browser support.
- Use CSP to restrict navigation.
- Sanitize user-generated links to enforce `rel="noopener"`.

## References

- [Reverse Tabnabbing - OWASP - October 20, 2020](https://owasp.org/www-community/attacks/Reverse_Tabnabbing)
- [Tabnabbing - Wikipedia - May 25, 2010](https://en.wikipedia.org/wiki/Tabnabbing)
