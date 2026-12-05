/**
 * OpenHunt Detection: Host Header Poisoning Reflection
 * ID: hunt-host-header-poisoning
 * Category: SSRF & Request Manipulation
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/host-header-attacks/
 * Community overlap: hostname-in-response (complements — community workflow detects any host reflection; this detects reflection specifically in exploitable HTML contexts)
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

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const host = request.getHost();
  const path = request.getPath();
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respBody = response.getBody()?.toText() ?? '';

  if (!respBody) return;

  const findings = [];

  // Collect host values to check
  const hostsToCheck = [];
  const hostHeader = reqHeaders['host']?.[0];
  if (hostHeader) hostsToCheck.push({ name: 'Host', value: hostHeader });

  const xForwardedHost = reqHeaders['x-forwarded-host']?.[0];
  if (xForwardedHost) hostsToCheck.push({ name: 'X-Forwarded-Host', value: xForwardedHost });

  const xHost = reqHeaders['x-host']?.[0];
  if (xHost) hostsToCheck.push({ name: 'X-Host', value: xHost });

  if (hostsToCheck.length === 0) return;

  // Exploitable context patterns
  for (const headerInfo of hostsToCheck) {
    const hv = headerInfo.value.replace(/:\d+$/, ''); // Strip port for matching
    if (!hv || hv.length < 3) continue;

    // Escape for regex
    const escaped = hv.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const contexts = [];

    // href="...host..."
    const hrefPattern = new RegExp(`href\\s*=\\s*["'][^"']*${escaped}[^"']*["']`, 'gi');
    if (hrefPattern.test(respBody)) {
      contexts.push('href attribute');
    }

    // src="...host..."
    const srcPattern = new RegExp(`src\\s*=\\s*["'][^"']*${escaped}[^"']*["']`, 'gi');
    if (srcPattern.test(respBody)) {
      contexts.push('src attribute');
    }

    // <link rel="canonical" href="...host..."
    const canonicalPattern = new RegExp(`<link[^>]+rel\\s*=\\s*["']canonical["'][^>]+href\\s*=\\s*["'][^"']*${escaped}`, 'gi');
    if (canonicalPattern.test(respBody)) {
      contexts.push('canonical link');
    }

    // <meta property="og:url" content="...host..."
    const ogUrlPattern = new RegExp(`<meta[^>]+property\\s*=\\s*["']og:url["'][^>]+content\\s*=\\s*["'][^"']*${escaped}`, 'gi');
    if (ogUrlPattern.test(respBody)) {
      contexts.push('og:url meta tag');
    }

    // action="...host..."
    const actionPattern = new RegExp(`action\\s*=\\s*["'][^"']*${escaped}[^"']*["']`, 'gi');
    if (actionPattern.test(respBody)) {
      contexts.push('form action');
    }

    // JSON base_url / baseUrl
    const baseUrlPattern = new RegExp(`["'](base_?[Uu]rl|baseURL)["']\\s*:\\s*["'][^"']*${escaped}`, 'gi');
    if (baseUrlPattern.test(respBody)) {
      contexts.push('JSON base URL');
    }

    // Password reset link patterns
    const resetPattern = new RegExp(`(reset|password|confirm|verify|activate)[^"']*${escaped}`, 'gi');
    if (resetPattern.test(respBody)) {
      contexts.push('password reset/verification link');
    }

    if (contexts.length > 0) {
      const confidence = contexts.includes('canonical link') || contexts.includes('form action') || contexts.includes('password reset/verification link') ? 'High' : 'Medium';
      findings.push({
        title: `DETECT: Host Header Reflected in Exploitable Context (${headerInfo.name})`,
        detail: `Header: ${headerInfo.name}: ${headerInfo.value}\nReflected in: ${contexts.join(', ')}\nThese contexts allow attackers to poison URLs in cached pages, steal credentials via password reset poisoning, or manipulate canonical URLs for SEO/phishing`,
        confidence: confidence,
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-host-header-poison:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Send request with modified Host header to confirm reflection and test for cache poisoning or password reset poisoning\nSkill: ~/.claude/skills/host-header-attacks/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
