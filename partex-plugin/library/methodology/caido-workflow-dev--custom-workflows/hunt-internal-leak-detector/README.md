# Internal Infrastructure Leak Detector

**ID:** `hunt-internal-leak-detector`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies internal infrastructure information leaked in both response headers and body: RFC1918 private IP addresses (10.x, 172.16-31.x, 192.168.x), internal hostnames (.internal, .corp, .local, .intranet, .private), AWS ARNs with account IDs, Kubernetes service DNS names (svc.cluster.local), container registry image references (GCR, Docker Hub, ACR, ECR), and CI/CD runner paths (Jenkins, GitHub Actions, CircleCI). See `skills/server-side-request-forgery/`.

## Detection criteria

- **rfc1918**: `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x` (word-boundary matched)
- **internal-hostname**: `*.internal`, `*.corp`, `*.local`, `*.intranet`, `*.private`
- **aws-arn**: `arn:aws:<service>:<region>:<12-digit-id>:<resource>`
- **kubernetes**: `<service>.<namespace>.svc.cluster.local`
- **docker-image**: `gcr.io/`, `docker.io/`, `*.azurecr.io/`, `*.dkr.ecr.*.amazonaws.com/`
- **cicd-path**: `/var/lib/jenkins`, `/home/runner`, `/home/circleci`, `GITHUB_ACTIONS`
- Checks both response headers (stringified) and response body
- Binary content types (image/*, audio/*, video/*, font/*) skipped

## Signal output

- **Title:** `DETECT: RFC1918 Private IP Address Leaked` / `DETECT: Kubernetes Service DNS Name Leaked` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-internal-leak:<host>:<path>:<slug>`

## False positive rate

**Medium** -- RFC1918 addresses can appear in legitimate contexts (e.g., documentation, API examples). Kubernetes DNS and container registry references are high-confidence. Internal hostnames may match legitimate `.local` domains in some environments.

## Next steps

For private IPs: use as SSRF targets to access internal services. For internal hostnames: enumerate sibling services using the naming convention. For ARNs: extract account ID for cross-account attacks. For Kubernetes DNS: target internal services via SSRF. For container images: attempt unauthenticated pulls from the registry.

## Community workflow overlap

None -- no community workflow covers internal infrastructure leak detection across headers and body.
