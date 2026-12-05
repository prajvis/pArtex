/**
 * OpenHunt Detection: CSRF Surface Mapper
 * ID: hunt-csrf-surface-mapper
 * Category: SSRF & Request Manipulation
 * Colour: #f59e0b
 * Dedup: per-host + method + path
 * Skill refs: ~/.claude/skills/cross-site-request-forgery/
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
  const method = request.getMethod().toUpperCase();
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());

  // Only check state-changing methods
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) return;

  // Skip if request uses Bearer token auth (API token, CSRF not applicable)
  const authHeader = reqHeaders['authorization']?.[0] ?? '';
  if (authHeader.toLowerCase().startsWith('bearer ')) return;

  // Skip if Content-Type is application/json (browser forms cannot submit JSON without CORS preflight)
  const contentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
  if (contentType.includes('application/json')) return;

  // Skip static asset paths
  const staticExts = /\.(js|css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|map)$/i;
  if (staticExts.test(path)) return;

  // Check for CSRF token in request headers
  const csrfHeaders = [
    'x-csrf-token', 'x-xsrf-token', 'x-csrftoken',
    'csrf-token', 'x-requested-with'
  ];
  const hasCsrfHeader = csrfHeaders.some(h => reqHeaders[h]?.[0]);

  // Check for CSRF token in request body
  const bodyText = request.getBody()?.toText() ?? '';
  const csrfBodyParams = [
    '_csrf', 'csrf_token', 'csrfmiddlewaretoken', 'authenticity_token',
    '__requestverificationtoken', '_token', 'csrf', 'xsrf_token',
    '__csrf_token', 'csrftoken'
  ];
  const bodyLower = bodyText.toLowerCase();
  const hasCsrfBody = csrfBodyParams.some(p => bodyLower.includes(p + '='));

  // Check for CSRF token in query string
  const query = (request.getQuery() ?? '').toLowerCase();
  const hasCsrfQuery = csrfBodyParams.some(p => query.includes(p + '='));

  if (hasCsrfHeader || hasCsrfBody || hasCsrfQuery) return;

  // Check for Origin/Referer headers (server may validate these)
  const hasOrigin = !!reqHeaders['origin']?.[0];
  const hasReferer = !!reqHeaders['referer']?.[0];

  // Check SameSite cookie attributes in response
  const setCookies = respHeaders['set-cookie'] ?? [];
  let hasSessionCookie = false;
  let hasSameSiteProtection = false;

  for (const cookie of setCookies) {
    const cookieLower = cookie.toLowerCase();
    if (cookieLower.match(/session|auth|token|jwt|sid|logged|user/)) {
      hasSessionCookie = true;
      if (cookieLower.includes('samesite=strict') || cookieLower.includes('samesite=lax')) {
        hasSameSiteProtection = true;
      }
    }
  }

  // Also check if request already has session cookies (even without Set-Cookie in response)
  const requestCookies = reqHeaders['cookie']?.[0] ?? '';
  const hasSessionInRequest = /session|auth|token|jwt|sid|logged/i.test(requestCookies);

  // Determine confidence
  let confidence = 'Low';
  let detail = `State-changing ${method} request without CSRF token protection`;

  if (hasSessionCookie && !hasSameSiteProtection) {
    confidence = 'High';
    detail += `\nSession cookie set WITHOUT SameSite protection — highly exploitable`;
  } else if (hasSessionInRequest) {
    confidence = 'Medium';
    detail += `\nRequest contains session cookies — CSRF may be exploitable depending on SameSite defaults`;
  }

  if (!hasOrigin && !hasReferer) {
    detail += `\nNo Origin or Referer headers in request — server cannot perform header-based CSRF validation`;
  }

  detail += `\nContent-Type: ${contentType || 'not set'}`;

  const dedupeKey = `detect:hunt-csrf-surface:${host}:${method}:${path}`;

  await sdk.findings.create({
    title: `DETECT: CSRF Surface (${method} ${path.substring(0, 60)})`,
    description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${confidence}\n${detail}\nNext step: Create a CSRF PoC HTML form targeting this endpoint and test if the action completes cross-origin\nSkill: ~/.claude/skills/cross-site-request-forgery/`,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
