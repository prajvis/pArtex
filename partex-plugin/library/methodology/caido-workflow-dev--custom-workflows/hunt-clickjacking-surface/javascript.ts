/**
 * OpenHunt Detection: Clickjacking Surface
 * ID: hunt-clickjacking-surface
 * Category: XSS & Client-Side
 * Colour: #6b7280
 * Dedup: per-host (XFO/CSP frame-ancestors policy is host-wide; per-path emitted N findings per N HTML pages)
 * Skill refs: ~/.claude/skills/clickjacking/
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
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  // Only check HTML responses with status 200
  if (code !== 200) return;
  if (!respContentType.includes('text/html')) return;
  if (respBody.length > 500000) return;

  // Check for X-Frame-Options header (any value counts as protected)
  const xfo = respHeaders['x-frame-options'];
  const hasXFO = !!(xfo && xfo.length > 0);

  // Check for frame-ancestors in Content-Security-Policy header
  const cspHeader = (respHeaders['content-security-policy']?.[0] ?? '').toLowerCase();
  const hasFrameAncestors = cspHeader.includes('frame-ancestors');

  // Only flag if BOTH protections are missing
  if (hasXFO || hasFrameAncestors) return;

  // Check if the page appears authenticated
  const reqHeaders = lowerHeaders(request.getHeaders());
  const cookieHeader = (reqHeaders['cookie']?.[0] ?? '').toLowerCase();

  const sessionCookieNames = [
    'phpsessid',
    'jsessionid',
    'asp.net_sessionid',
    'connect.sid',
    'session_id',
    'sessionid',
    'sid',
    'laravel_session',
    '_session_id',
    'ci_session',
    'csrftoken',
    'auth_token',
    'access_token',
    'logged_in',
    'remember_me',
    'remember_token',
  ];

  const hasSessionCookieInRequest = sessionCookieNames.some((name) =>
    cookieHeader.includes(name)
  );

  const setCookieHeaders = respHeaders['set-cookie'] ?? [];
  const setCookieText = setCookieHeaders.join(' ').toLowerCase();
  const hasSessionSetCookie = sessionCookieNames.some((name) =>
    setCookieText.includes(name)
  );

  const isAuthenticated = hasSessionCookieInRequest || hasSessionSetCookie;

  // Only flag authenticated pages to reduce noise — unauthenticated pages
  // without frame protection are common and low-impact
  if (!isAuthenticated) return;

  const confidence = 'High';
  const title = 'DETECT: Clickjacking Surface (Authenticated)';

  const dedupeKey = `detect:hunt-clickjacking-surface:${host}`;

  const details = [
    `Host: ${host}`,
    `Path: ${path}`,
    `Confidence: ${confidence}`,
    `X-Frame-Options: missing`,
    `CSP frame-ancestors: missing`,
    isAuthenticated
      ? 'Page appears authenticated — higher clickjacking impact (state-changing actions likely available)'
      : 'Page does not appear authenticated — lower impact but still frameable',
    'Next step: Attempt to frame the page in an attacker-controlled iframe and test for state-changing actions',
    'Skill: ~/.claude/skills/clickjacking/',
  ].join('\n');

  await sdk.findings.create({
    title,
    description: details,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
