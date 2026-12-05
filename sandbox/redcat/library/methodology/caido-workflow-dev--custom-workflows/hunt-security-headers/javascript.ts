/**
 * OpenHunt Detection: Missing Security Headers
 * ID: hunt-security-headers
 * Category: Headers & Security Configuration
 * Colour: #6b7280
 * Dedup: per-host
 * Skill refs: ~/.claude/skills/csp-bypass/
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

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const host = request.getHost();
  const path = request.getPath();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only text/html, only 2xx
  if (!contentType.includes('text/html')) return;
  if (code < 200 || code >= 300) return;

  const body = response.getBody()?.toText() ?? '';

  // Only fire on real application pages — require interactive HTML tags
  const hasAppContent = /<script/i.test(body) || /<link/i.test(body)
    || /<form/i.test(body) || /<meta/i.test(body);
  if (!hasAppContent) return;

  const missing = [];

  // 1. X-Content-Type-Options
  const xcto = (respHeaders['x-content-type-options']?.[0] ?? '').toLowerCase();
  if (xcto !== 'nosniff') {
    missing.push('X-Content-Type-Options: nosniff — browser may MIME-sniff responses into executable types');
  }

  const csp = respHeaders['content-security-policy']?.[0] ?? '';

  // 2. Referrer-Policy
  if (!respHeaders['referrer-policy']?.[0]) {
    missing.push('Referrer-Policy — sensitive URL parameters may leak via Referer header');
  }

  // 3. Permissions-Policy (or Feature-Policy)
  if (!respHeaders['permissions-policy']?.[0] && !respHeaders['feature-policy']?.[0]) {
    missing.push('Permissions-Policy — browser features (camera, mic, geolocation) not restricted');
  }

  // 4. Content-Security-Policy
  if (!csp) {
    missing.push('Content-Security-Policy — no XSS mitigation via CSP');
  }

  // 5. Cache-Control — only if request cookies suggest a session
  const reqCookies = (lowerHeaders(request.getHeaders())['cookie']?.[0] ?? '').toLowerCase();
  if (reqCookies.match(/session|token|auth/)) {
    const cacheControl = (respHeaders['cache-control']?.[0] ?? '').toLowerCase();
    if (!cacheControl.includes('no-store') && !cacheControl.includes('no-cache') && !cacheControl.includes('private')) {
      missing.push('Cache-Control (no-store/no-cache/private) — authenticated response may be cached by intermediaries');
    }
  }

  // Threshold: flag only if 2+ headers missing
  if (missing.length < 2) return;

  const dedupeKey = `detect:hunt-security-headers:${host}`;

  await sdk.findings.create({
    title: `DETECT: ${missing.length} Security Headers Missing`,
    description: `Host: ${host}\nPath: ${path}\nConfidence: Medium\nMissing headers (${missing.length}):\n${missing.map(m => '- ' + m).join('\n')}\nNext step: Verify header configuration across all response types. Recommend adding missing headers in the web server or application middleware.\nSkill: ~/.claude/skills/csp-bypass/`,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
