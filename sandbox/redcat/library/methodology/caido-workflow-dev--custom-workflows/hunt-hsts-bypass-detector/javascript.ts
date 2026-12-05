/**
 * OpenHunt Detection: HSTS Bypass Detector
 * ID: hunt-hsts-bypass-detector
 * Category: Headers & Security Configuration
 * Colour: #6b7280
 * Dedup: per-host
 * Skill refs: ~/.claude/skills/reverse-proxy-misconfiguration/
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
  const tls = request.getTls();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());

  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only check HTTPS HTML responses on the root path
  // HSTS is a per-host config — checking only root reduces noise while still catching it
  if (!tls) return;
  if (code < 200 || code >= 400) return;
  if (!contentType.includes('text/html')) return;
  if (path !== '/' && path !== '') return;

  const stsHeader = respHeaders['strict-transport-security']?.[0] ?? '';
  const findings = [];

  if (!stsHeader) {
    // No HSTS header at all
    findings.push({
      title: 'DETECT: Missing HSTS Header',
      detail: `HTTPS response has no Strict-Transport-Security header\nVulnerable to SSL stripping attacks on first visit (before browser caches HSTS)\nStatus: ${code}`,
      confidence: 'Medium',
    });
  } else {
    const stsLower = stsHeader.toLowerCase();

    // Extract max-age value
    const maxAgeMatch = stsLower.match(/max-age\s*=\s*(\d+)/);
    const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 0;
    const oneYear = 31536000;

    const issues = [];

    if (maxAge === 0) {
      issues.push('max-age=0 effectively disables HSTS');
    } else if (maxAge < oneYear) {
      issues.push(`max-age=${maxAge} is less than 1 year (${oneYear}) — HSTS preload requires at least 1 year`);
    }

    if (!stsLower.includes('includesubdomains')) {
      issues.push('Missing includeSubDomains — subdomains are not protected by HSTS');
    }

    if (issues.length > 0) {
      findings.push({
        title: 'DETECT: Weak HSTS Configuration',
        detail: `Strict-Transport-Security: ${stsHeader}\nIssues:\n${issues.map(i => '- ' + i).join('\n')}`,
        confidence: 'Medium',
      });
    }
  }

  // Create findings — dedup per host since HSTS is a per-host configuration
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-hsts-bypass:${host}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Verify with curl over HTTP to confirm SSL stripping is possible. Check if domain is on HSTS preload list.\nSkill: ~/.claude/skills/reverse-proxy-misconfiguration/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
