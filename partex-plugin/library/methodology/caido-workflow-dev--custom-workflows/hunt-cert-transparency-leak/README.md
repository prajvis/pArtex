# Certificate Transparency Leak

**ID:** `hunt-cert-transparency-leak`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Identifies subdomain and internal domain information leaked through certificate details in error pages, response bodies, and headers. Certificate CN and SAN fields, SSL error pages, and Alt-Svc headers can reveal the full scope of an organization's infrastructure. See `skills/subdomain-takeover/`.

## Detection criteria

- `CN=*.example.com` or `CN=sub.example.com` patterns in response body
- `DNS:` entries from subjectAltName revealing subdomains
- SSL/TLS certificate error pages (mismatch, bad domain) revealing domain names
- `Alt-Svc` header referencing alternative domain names

## Signal output

- **Title:** `DETECT: Certificate CN Leaks Domain Names` / `DETECT: Certificate SAN Leaks Subdomains` / `DETECT: Certificate Error Reveals Domain Info` / `DETECT: Alt-Svc Header Reveals Alternative Domains`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-cert-transparency:<host>:<path>:<slug>`

## False positive rate

**Low** -- Certificate patterns (CN=, DNS:) are highly specific. Error page detection may trigger on security documentation pages.

## Next steps

Use discovered subdomains for scope expansion. Query certificate transparency logs (crt.sh) for additional entries. Test subdomain takeover on discovered but potentially abandoned domains.

## Community workflow overlap

Complements `hunt-subdomain-takeover` which checks for takeover indicators on known subdomains.
