# Subdomain Takeover Indicators

**ID:** `hunt-subdomain-takeover`
**Category:** Cloud & Infrastructure
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies cloud provider error pages in HTTP responses that indicate the target subdomain's DNS points to an unclaimed resource. When a CNAME record points to a cloud service (S3, Heroku, GitHub Pages, Azure, etc.) but the resource no longer exists, an attacker can claim that resource and serve arbitrary content on the victim's subdomain. See `skills/reverse-proxy-misconfiguration/`.

## Detection criteria

- GitHub Pages: "There isn't a GitHub Pages site here"
- Heroku: "No such app", Heroku CDN error page
- Amazon S3: "NoSuchBucket", "The specified bucket does not exist"
- Azure: "This web app is stopped", "Web App - Unavailable"
- Shopify: "Sorry, this shop is currently unavailable"
- Fastly: "Fastly error: unknown domain"
- Netlify: "Not Found - Request ID"
- Pantheon: "The gods are wise", "404 error unknown site"
- WP Engine, Ghost, Cargo, Tumblr, Unbounce, Surge.sh, Zendesk, Vercel, Cloudflare Pages, Fly.io, Elastic Beanstalk

## Signal output

- **Title:** `DETECT: Subdomain Takeover — <Provider>`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-subdomain-takeover:<host>`

## False positive rate

**Low** — These signatures are specific to unclaimed resource error pages. The main false positive scenario is when the provider error page is intentionally served (e.g., during migration). Always verify the CNAME chain before reporting.

## Next steps

Verify DNS records (`dig CNAME <subdomain>`) to confirm the dangling reference. Attempt to claim the resource on the identified provider. This is typically a critical/high severity finding as it enables full content control on the victim's domain, enabling cookie theft, phishing, and CSP bypass.

## Community workflow overlap

None — no community workflow covers subdomain takeover detection.
