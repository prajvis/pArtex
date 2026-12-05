/**
 * OpenHunt Detection: Reverse Proxy Misconfiguration
 * ID: hunt-reverse-proxy-misconfig
 * Category: Caching & Proxies
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/reverse-proxy-misconfiguration/
 * Community overlap: none (proxy-chain fingerprinting deferred to hunt-request-smuggling-indicators)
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
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const reqHeaders = lowerHeaders(request.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip binary content types
  if (
    contentType.includes('image/') ||
    contentType.includes('font/') ||
    contentType.includes('audio/') ||
    contentType.includes('video/') ||
    contentType.includes('application/octet-stream') ||
    contentType.includes('application/zip') ||
    contentType.includes('application/pdf')
  ) return;

  const respBody = response.getBody()?.toText() ?? '';
  const pathLower = path.toLowerCase();

  const findings = [];

  // --- Detection 1: IP ACL bypass headers in request ---
  const aclBypassHeaders = [
    'x-forwarded-for', 'x-real-ip', 'true-client-ip', 'x-client-ip',
    'x-originating-ip', 'cf-connecting-ip', 'x-cluster-client-ip'
  ];
  const internalIpRegex = /127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|::1|0\.0\.0\.0|localhost/i;
  const foundBypassHeaders = [];
  for (const h of aclBypassHeaders) {
    const val = reqHeaders[h]?.[0];
    if (val && internalIpRegex.test(val)) {
      foundBypassHeaders.push(`${h}: ${val}`);
    }
  }
  if (foundBypassHeaders.length > 0) {
    findings.push({
      title: 'DETECT: IP ACL Bypass Headers with Internal IPs',
      detail: `Headers: ${foundBypassHeaders.join(', ')}\nInternal IP addresses in forwarding headers may bypass IP-based access controls if the proxy trusts client-supplied values`,
      confidence: 'Medium',
    });
  }

  // --- Detection 2: ESI injection probes ---
  const hasSurrogateControl = !!respHeaders['surrogate-control']?.[0];
  const hasEsiInResponse = respBody.includes('<!--esi') || respBody.includes('<esi:');
  const hasEsiInRequest = false; // Request body ESI is uncommon but check headers
  const surrogateCapability = respHeaders['surrogate-control']?.[0] ?? '';

  if (hasSurrogateControl) {
    findings.push({
      title: 'DETECT: Surrogate-Control Header (ESI Surface)',
      detail: `Surrogate-Control: ${surrogateCapability}\nSurrogate-Control header indicates Edge Side Includes processing — test for ESI injection via <esi:include src="..."> in reflected parameters`,
      confidence: 'Medium',
    });
  }
  if (hasEsiInResponse) {
    findings.push({
      title: 'DETECT: ESI Tags in Response Body',
      detail: `ESI tags (<!--esi or <esi:) found in response body\nESI tags in responses confirm edge processing — test if user-controlled input can inject ESI tags to include arbitrary URLs or execute XSLT`,
      confidence: 'High',
    });
  }

  // --- Detection 3: WAF bypass URL encoding ---
  const encodingPatterns = [
    { pattern: /%2e%2e%3b/i, name: 'encoded ..;' },
    { pattern: /%252e/i, name: 'double-encoded dot' },
    { pattern: /%u002e/i, name: 'unicode dot' },
    { pattern: /%c0%ae/i, name: 'overlong UTF-8 dot' },
    { pattern: /%ef%bc%8f/i, name: 'fullwidth slash' },
    { pattern: /\.\.;/i, name: 'path traversal with semicolon' },
  ];
  for (const ep of encodingPatterns) {
    if (ep.pattern.test(path) && code >= 200 && code < 400) {
      findings.push({
        title: `DETECT: Encoded Path Traversal Accepted (${ep.name})`,
        detail: `Path: ${path}\nEncoding: ${ep.name}\nStatus: ${code}\nThe server returned a success response with encoded path traversal sequences — the proxy may normalize the path differently than the backend, enabling ACL bypass`,
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection 4: Proxy-restricted endpoints (403/401) ---
  const restrictedPaths = [
    '/admin', '/internal', '/status', '/actuator', '/management',
    '/healthcheck', '/debug', '/metrics', '/console', '/server-status',
    '/server-info', '/.env', '/config', '/swagger', '/api-docs'
  ];
  const matchedRestricted = restrictedPaths.filter(p => pathLower.startsWith(p) || pathLower.includes(p + '/'));
  if (matchedRestricted.length > 0 && (code === 403 || code === 401)) {
    findings.push({
      title: `DETECT: Proxy-Restricted Endpoint (${code})`,
      detail: `Path: ${path}\nStatus: ${code}\nMatched: ${matchedRestricted.join(', ')}\nRestricted admin/internal endpoint — test bypass via path normalization (..;/, URL encoding, trailing dot, case variation) and IP header spoofing`,
      confidence: 'Medium',
    });
  }

  // --- Detection 5: Wildcard TLS certificate ---
  // Note: Checking response headers/body for certificate info exposure
  if (respBody.length > 0) {
    const wildcardRegex = /\*\.[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}/;
    const sanRegex = /subject\s*alternative\s*name/i;
    if (wildcardRegex.test(respBody) || sanRegex.test(respBody)) {
      const wildcardMatch = respBody.match(wildcardRegex)?.[0];
      findings.push({
        title: 'DETECT: Wildcard TLS Certificate Exposure',
        detail: `${wildcardMatch ? 'Wildcard: ' + wildcardMatch : 'Subject Alternative Name reference detected'}\nWildcard certificates shared across services increase subdomain takeover impact and may enable cross-service attacks via virtual host routing confusion`,
        confidence: 'Low',
      });
    }
  }

  // --- Detection 6: ACL bypass indicator — 200 with spoofed headers ---
  if (code === 200 && foundBypassHeaders.length > 0) {
    const isAdminPath = restrictedPaths.some(p => pathLower.startsWith(p) || pathLower.includes(p + '/'));
    if (isAdminPath) {
      findings.push({
        title: 'DETECT: Potential ACL Bypass — 200 on Restricted Path with IP Spoof',
        detail: `Path: ${path}\nStatus: 200\nIP bypass headers present: ${foundBypassHeaders.join(', ')}\nSuccess response on typically restricted path with internal IP forwarding headers — verify if access control was actually bypassed`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 7: Host header manipulation ---
  const hostHeader = reqHeaders['host']?.[0] ?? '';
  if (hostHeader.includes('@')) {
    findings.push({
      title: 'DETECT: Host Header Contains @ Character',
      detail: `Host: ${hostHeader}\nThe @ character in Host header can cause URL parsing confusion between proxy and backend — the proxy may route based on the part after @, while the app sees the full value`,
      confidence: 'Medium',
    });
  }
  // Port-only or unusual host values
  if (/^:\d+$/.test(hostHeader)) {
    findings.push({
      title: 'DETECT: Host Header Port-Only Value',
      detail: `Host: ${hostHeader}\nPort-only Host header value may cause routing confusion in reverse proxy configurations`,
      confidence: 'Medium',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-proxy-misconfig:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test for path normalization bypass, hop-by-hop header abuse, and IP ACL bypass across the proxy chain\nSkill: ~/.claude/skills/reverse-proxy-misconfiguration/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
