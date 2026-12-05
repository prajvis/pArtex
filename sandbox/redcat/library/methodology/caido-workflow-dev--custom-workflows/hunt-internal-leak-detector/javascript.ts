/**
 * OpenHunt Detection: Internal Infrastructure Leak Detector
 * ID: hunt-internal-leak-detector
 * Category: Information Disclosure
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/server-side-request-forgery/
 * Community overlap: none
 */
/**
 * Case-insensitive header lookup helper.
 * Caido SDK getHeaders() returns original-case keys (e.g. Content-Type, X-Powered-By).
 * This helper normalises them to lowercase for consistent access.
 */
function lowerHeaders(hdrs) {
  const out = {};
  const keys = Object.keys(hdrs);
  for (let i = 0; i < keys.length; i++) {
    out[keys[i].toLowerCase()] = hdrs[keys[i]];
  }
  return out;
}

export async function run({ request, response }, sdk) {
  if (!response) return;

  const host = request.getHost();
  const path = request.getPath();
  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  const findings = [];

  // --- Scan ALL response headers for internal infrastructure leaks ---
  // Headers like X-Backend-Server, X-Upstream, X-Real-IP, Via, Location often contain private IPs
  const allHeaderValues = Object.values(respHeaders).flat().join(' ');

  const rfc1918Patterns = [
    /\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/,
    /\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b/,
    /\b192\.168\.\d{1,3}\.\d{1,3}\b/,
  ];

  const internalHostnameRe = /[a-zA-Z0-9-]+\.(internal|corp|local|intranet|private)\b/i;

  // Check headers for RFC1918 IPs
  for (const re of rfc1918Patterns) {
    const match = re.exec(allHeaderValues);
    if (match) {
      findings.push({
        slug: 'rfc1918-header',
        title: 'DETECT: RFC1918 Private IP in Response Header',
        detail: `Private IP: ${match[0]}\nPrivate IP found in response headers — reveals internal network topology and backend addressing`,
        confidence: 'Medium',
      });
      break;
    }
  }

  // Check headers for internal hostnames
  const headerHostMatch = allHeaderValues.match(internalHostnameRe);
  if (headerHostMatch) {
    findings.push({
      slug: 'internal-hostname-header',
      title: 'DETECT: Internal Hostname in Response Header',
      detail: `Hostname: ${headerHostMatch[0]}\nInternal hostname found in response headers — reveals naming conventions and internal services`,
      confidence: 'Medium',
    });
  }

  if ((response.getBody()?.length ?? 0) > 500000) {
    // Still emit header-based findings even if body is too large
    for (const f of findings) {
      const dedupeKey = `detect:hunt-internal-leak:${host}:${path}:${f.slug}`;
      await sdk.findings.create({
        title: f.title,
        description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Map internal infrastructure from leaked references. Use SSRF to reach internal IPs and hostnames. Enumerate cloud resources from ARNs.\nSkill: ~/.claude/skills/server-side-request-forgery/`,
        reporter: 'openhunt-detect',
        request,
        dedupeKey: dedupeKey,
      });
    }
    return;
  }

  // Skip binary content types
  if (/^(image|audio|video|font)\//.test(contentType)) return;

  const respBody = response.getBody()?.toText() ?? '';

  // Check both headers and body for remaining detections
  const headerStr = Object.entries(respHeaders)
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
    .join('\n');
  const searchText = headerStr + '\n' + respBody;

  // --- Detection 1: rfc1918 in body (skip if already found in headers) ---
  if (!findings.some(f => f.slug === 'rfc1918-header')) {
    for (const re of rfc1918Patterns) {
      const match = re.exec(searchText);
      if (match) {
        findings.push({
          slug: 'rfc1918',
          title: 'DETECT: RFC1918 Private IP Address Leaked',
          detail: `Private IP: ${match[0]}\nInternal IP addresses reveal network topology and can be used to target SSRF attacks at internal services`,
          confidence: 'Medium',
        });
        break;
      }
    }
  }

  // --- Detection 2: internal-hostname in body (skip if already found in headers) ---
  if (!findings.some(f => f.slug === 'internal-hostname-header')) {
    const hostnameMatch = searchText.match(internalHostnameRe);
    if (hostnameMatch) {
      findings.push({
        slug: 'internal-hostname',
        title: 'DETECT: Internal Hostname Leaked',
        detail: `Hostname: ${hostnameMatch[0]}\nInternal hostnames reveal naming conventions and can be used to enumerate internal services via SSRF or DNS rebinding`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 3: aws-arn ---
  const arnMatch = searchText.match(/arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s'"]{1,100}/);
  if (arnMatch) {
    findings.push({
      slug: 'aws-arn',
      title: 'DETECT: AWS ARN Leaked in Response',
      detail: `ARN: ${arnMatch[0].substring(0, 200)}\nExposes AWS account ID, service, and resource path — enables cross-account enumeration and privilege escalation`,
      confidence: 'Medium',
    });
  }

  // --- Detection 4: kubernetes ---
  const k8sMatch = searchText.match(/[a-z0-9-]+\.[a-z0-9-]+\.svc\.cluster\.local/);
  if (k8sMatch) {
    findings.push({
      slug: 'kubernetes',
      title: 'DETECT: Kubernetes Service DNS Name Leaked',
      detail: `K8s service: ${k8sMatch[0]}\nKubernetes internal DNS names reveal cluster topology — target via SSRF to access internal services`,
      confidence: 'High',
    });
  }

  // --- Detection 5: docker-image ---
  const dockerPatterns = [
    /(gcr\.io)\/[^\s'"]{1,100}/,
    /(docker\.io)\/[^\s'"]{1,100}/,
    /([a-z]+\.azurecr\.io)\/[^\s'"]{1,100}/,
    /(\d+\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)\/[^\s'"]{1,100}/,
  ];
  for (const re of dockerPatterns) {
    const match = re.exec(searchText);
    if (match) {
      findings.push({
        slug: 'docker-image',
        title: 'DETECT: Container Registry Image Reference Leaked',
        detail: `Image reference: ${match[0].substring(0, 200)}\nContainer registry references expose internal image names and may allow unauthenticated pulls`,
        confidence: 'Medium',
      });
      break;
    }
  }

  // --- Detection 6: cicd-path ---
  const cicdPatterns = [
    { re: /\/var\/lib\/jenkins/, name: 'Jenkins home' },
    { re: /\/home\/runner/, name: 'GitHub Actions runner' },
    { re: /\/home\/circleci/, name: 'CircleCI runner' },
    { re: /GITHUB_ACTIONS/, name: 'GitHub Actions env var' },
  ];
  for (const { re, name } of cicdPatterns) {
    const match = re.exec(searchText);
    if (match) {
      findings.push({
        slug: 'cicd-path',
        title: `DETECT: CI/CD Path Leaked (${name})`,
        detail: `CI/CD indicator: ${match[0]}\nCI/CD paths reveal the build environment and may indicate that secrets or build artifacts are accessible`,
        confidence: 'Medium',
      });
      break;
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-internal-leak:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Map internal infrastructure from leaked references. Use SSRF to reach internal IPs and hostnames. Enumerate cloud resources from ARNs.\nSkill: ~/.claude/skills/server-side-request-forgery/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
