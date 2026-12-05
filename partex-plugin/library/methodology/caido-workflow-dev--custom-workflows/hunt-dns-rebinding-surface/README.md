# DNS Rebinding Surface

**ID:** `hunt-dns-rebinding-surface`
**Category:** Server-Side Request
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Identifies DNS rebinding attack surface by detecting cloud metadata (IMDS) leaks in responses, slow server-side URL fetches susceptible to TOCTOU exploitation, URL-accepting parameters that trigger server-side requests, and accessible localhost daemon ports. DNS rebinding exploits the gap between DNS validation and the actual HTTP fetch to redirect server-side requests to internal services.

## Detection criteria

- Response body containing cloud IMDS indicators: `iam/security-credentials`, `instance-identity`, `meta-data/ami-id`, `meta-data/hostname`, `meta-data/local-ipv4`, `computeMetadata`, `metadata-flavor`
- Roundtrip time exceeding 3000ms on requests with URL-accepting parameters (`url`, `webhook`, `callback`, `fetch`, `src`, `endpoint`, `uri`, `href`, `link`, `target`, `redirect`, `proxy`, `import_url`, `source_url`, `feed_url`, `image_url`, `avatar_url`, `dest`)
- Query string containing any of the above URL-accepting parameter names
- Responses on common localhost daemon ports (9222, 9229, 8080, 3000, 3001, 4200, 5000, 8000, 8888) returning 200 OK

## Signal output

- **Title:** `DETECT: Cloud Metadata in Response (IMDS Leak)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-dns-rebind:<host>:<path>:<slug>`

## False positive rate

Low

## Next steps

- Use DNS rebinding tools (rbndr.us, Singularity of Origin) to alternate resolution between an external IP and 169.254.169.254
- Verify whether URL-accepting parameters trigger server-side fetches by supplying a collaborator/callback URL
- For IMDS leaks, attempt to extract IAM credentials, instance identity, and network configuration
- For accessible localhost ports, test whether DNS rebinding can reach Chrome DevTools (9222), Node.js inspector (9229), or other local services
