# Cloud Resource Exposure

**ID:** `hunt-cloud-resource-exposure`
**Category:** Cloud & Infrastructure
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies cloud provider resource references leaked in HTTP responses: AWS S3 bucket URLs, CloudFront distributions, EC2/GCP metadata endpoint references, AWS ARNs (exposing account IDs), GCS bucket URLs, Azure Blob Storage URLs, Firebase database/app URLs, and AWS Cognito Identity Pool IDs. These references expose cloud infrastructure that may be misconfigured for public access. See `skills/web-cache-deception/`.

## Detection criteria

- S3 bucket URLs: `<bucket>.s3.amazonaws.com` or `s3.amazonaws.com/<bucket>`
- CloudFront: `<id>.cloudfront.net`
- Metadata endpoints: `169.254.169.254`, `metadata.google.internal`
- AWS ARNs: `arn:aws:<service>:<region>:<account-id>:<resource>`
- GCS: `storage.googleapis.com/<bucket>` or `<bucket>.storage.googleapis.com`
- Azure Blob: `<account>.blob.core.windows.net`
- Firebase: `<project>.firebaseio.com`, `<project>.firebaseapp.com`, `<project>.web.app`
- Cognito: Identity pool ID format `<region>:<uuid>`

## Signal output

- **Title:** `DETECT: AWS S3 Bucket URL in Response` / `DETECT: Cloud Metadata Endpoint Reference` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-cloud-exposure:<host>:<path>:<slug>`

## False positive rate

**Medium** — Cloud resource URLs in responses are common for legitimate CDN/storage usage. The significance depends on whether the resources have public access enabled. Metadata endpoint references are always high-value signals.

## Next steps

For S3/GCS/Azure buckets: test for public read (`aws s3 ls`), public write, and directory listing. For Firebase: test `.json` endpoint for unauthenticated access. For ARNs: extract account ID for cross-account enumeration. For metadata: investigate SSRF vectors.

## Community workflow overlap

None — no community workflow covers cloud resource detection.
