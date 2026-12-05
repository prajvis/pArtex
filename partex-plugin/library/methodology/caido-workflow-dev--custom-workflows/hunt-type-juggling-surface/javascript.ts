/**
 * OpenHunt Detection: Type Juggling Surface
 * ID: hunt-type-juggling-surface
 * Category: Authentication
 * Colour: #a855f7
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/type-juggling/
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
  const method = request.getMethod();
  const reqBody = request.getBody()?.toText() ?? '';
  const respBody = response.getBody()?.toText() ?? '';

  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());

  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();

  const findings = [];

  // --- Detection 1: PHP stack detection ---
  const phpIndicators = [];
  const xPoweredBy = (respHeaders['x-powered-by']?.[0] ?? '').toLowerCase();
  if (xPoweredBy.includes('php')) {
    phpIndicators.push('X-Powered-By: ' + (respHeaders['x-powered-by']?.[0] ?? ''));
  }

  const setCookieHeaders = respHeaders['set-cookie'] ?? [];
  const setCookieText = setCookieHeaders.join(' ').toLowerCase();
  if (setCookieText.includes('phpsessid')) {
    phpIndicators.push('PHPSESSID in Set-Cookie');
  }

  const cookieHeader = (reqHeaders['cookie']?.[0] ?? '').toLowerCase();
  if (cookieHeader.includes('phpsessid')) {
    phpIndicators.push('PHPSESSID in request Cookie');
  }

  if (/\.php(\?|$)/i.test(path)) {
    phpIndicators.push('Path ends in .php: ' + path);
  }

  const frameworkRe = /laravel_session|symfony|x-debug-token|ci_session/i;
  if (frameworkRe.test(setCookieText) || frameworkRe.test(respBody.substring(0, 5000))) {
    phpIndicators.push('PHP framework signature detected (Laravel/Symfony/CodeIgniter)');
  }

  const isPhpStack = phpIndicators.length > 0;

  // --- Detection 2: JSON auth endpoints with type-juggleable fields ---
  const authPathRe = /\/(login|auth|verify|authenticate|signin|sign-in|check|validate|token|session|confirm|reset|recover)(\/|$|\?)/i;
  const isAuthPath = authPathRe.test(path);

  if (isAuthPath && method === 'POST' && reqContentType.includes('application/json') && reqBody) {
    const juggleableFields = ['password', 'token', 'code', 'hash', 'otp', 'pin', 'secret', 'key', 'answer', 'verification'];
    const bodyLower = reqBody.toLowerCase();
    const matchedFields = juggleableFields.filter(function(f) { return bodyLower.includes('"' + f + '"'); });

    if (matchedFields.length > 0) {
      const phpNote = isPhpStack ? '\nPHP stack confirmed — type juggling with loose comparison (==) is highly likely' : '\nPHP stack not confirmed — type juggling may still apply if backend uses loose comparison';
      findings.push({
        title: 'DETECT: JSON Auth Endpoint with Type-Juggleable Fields',
        detail: 'Auth endpoint: ' + path + '\nJSON body fields: ' + matchedFields.join(', ') + '\nSend true, 0, [], or "0" instead of string values to test loose comparison bypass' + phpNote + (isPhpStack ? '\nPHP indicators: ' + phpIndicators.join('; ') : ''),
        confidence: isPhpStack ? 'High' : 'Medium',
      });
    }
  }

  // --- Detection 3: Hash comparison surface ---
  const hashParams = /\b(md5|sha1|sha256|hmac|hash|digest|checksum|signature|sig)\b/i;
  if (method === 'POST' && (hashParams.test(reqBody) || hashParams.test(request.getQuery() ?? ''))) {
    const matchSource = hashParams.test(reqBody) ? 'request body' : 'query string';
    const phpNote = isPhpStack ? '\nPHP stack confirmed — hash_equals() bypass via type juggling possible if == is used' : '';
    findings.push({
      title: 'DETECT: Hash Comparison Surface',
      detail: 'Hash-related parameters found in ' + matchSource + '\nPath: ' + path + '\nTest with magic hash values (e.g., "0e462097431906509019562988736854" which equals 0 in PHP loose comparison)' + phpNote,
      confidence: isPhpStack ? 'High' : 'Low',
    });
  }

  // --- Detection 4: Serialized PHP cookies ---
  if (cookieHeader) {
    const cookies = cookieHeader.split(';');
    for (var ci = 0; ci < cookies.length; ci++) {
      const val = (cookies[ci].split('=')[1] ?? '').trim();
      if (val.length > 40 && /^[A-Za-z0-9+/=%]+$/.test(val)) {
        const cookieName = (cookies[ci].split('=')[0] ?? '').trim().toLowerCase();
        if (/hmac|hash|sig|token|session|auth/i.test(cookieName)) {
          findings.push({
            title: 'DETECT: Serialized Cookie with Hash Indicator',
            detail: 'Cookie: ' + cookieName + ' (' + val.length + ' chars)\nLong base64-encoded cookie with hash/signature naming\nMay contain serialized PHP data with hash comparison — test type juggling on the hash portion',
            confidence: 'Low',
          });
          break;
        }
      }
    }
  }

  // --- Detection 5: PHP auth endpoints ---
  if (method === 'POST' && /\.php(\?|$)/i.test(path) && isAuthPath) {
    findings.push({
      title: 'DETECT: PHP Auth Endpoint',
      detail: 'POST to PHP auth endpoint: ' + path + '\nPHP loose comparison (==) on auth inputs is a common vulnerability\nTest with JSON Content-Type sending true/0/[] for password and token fields' + (isPhpStack ? '\nPHP indicators: ' + phpIndicators.join('; ') : ''),
      confidence: 'Medium',
    });
  }

  // --- Create findings ---
  for (var fi = 0; fi < findings.length; fi++) {
    const f = findings[fi];
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = 'detect:hunt-type-juggling-surface:' + host + ':' + path + ':' + slug;

    await sdk.findings.create({
      title: f.title,
      description: 'Host: ' + host + '\nPath: ' + path + '\nMethod: ' + method + '\nConfidence: ' + f.confidence + '\n' + f.detail + '\nNext step: Test type juggling by sending boolean true, integer 0, empty array [], or magic hash strings in place of expected string values\nSkill: ~/.claude/skills/type-juggling/',
      reporter: 'openhunt-detect',
      request: request,
      dedupeKey: dedupeKey,
    });
  }
}
