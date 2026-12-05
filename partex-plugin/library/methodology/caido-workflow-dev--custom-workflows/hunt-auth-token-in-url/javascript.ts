/**
 * OpenHunt Detection: Auth Token in URL Detector
 * ID: hunt-auth-token-in-url
 * Category: Authentication / Information Disclosure
 * Colour: #ef4444
 * Dedup: per-host-path-paramName
 * Skill refs: ~/.claude/skills/account-takeover/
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
  const query = request.getQuery() ?? '';
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());

  // Body size guard
  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // Sensitive query parameter names
  const sensitiveParams = [
    'token', 'access_token', 'api_key', 'apikey', 'api-key',
    'session', 'session_id', 'sessionid', 'code', 'secret',
    'key', 'auth', 'authorization', 'bearer', 'jwt',
    'refresh_token', 'id_token', 'auth_token', 'password',
    'passwd', 'reset_token', 'verification_token',
    'sid', 'ssid', 'stoken', 'csrf', 'xsrf',
  ];

  // Parse query string into param pairs
  function parseQuery(qs) {
    if (!qs) return [];
    return qs.split('&').map(pair => {
      const idx = pair.indexOf('=');
      if (idx === -1) return { name: pair, value: '' };
      return { name: pair.substring(0, idx), value: pair.substring(idx + 1) };
    });
  }

  const params = parseQuery(query);

  // --- Check 1: Known sensitive parameter names ---
  for (const param of params) {
    const paramLower = param.name.toLowerCase();
    if (sensitiveParams.includes(paramLower) && param.value.length > 0) {
      // Skip very short values that are likely not tokens (e.g., code=en)
      if (paramLower === 'code' && param.value.length < 10) continue;
      if (paramLower === 'key' && param.value.length < 8) continue;

      let detail = `Sensitive parameter "${param.name}" found in URL query string\nValue length: ${param.value.length} chars\nURL tokens are logged in browser history, server logs, Referer headers, and proxy caches`;

      // Special handling for OAuth code flow
      if (paramLower === 'code' && params.some(p => p.name.toLowerCase() === 'state')) {
        detail = `OAuth authorization code found in URL: ${param.name}=...\nOAuth codes in URLs are logged in browser history and may leak via Referer header\nEnsure code is single-use and short-lived`;
      }

      findings.push({
        slug: paramLower,
        title: `DETECT: Auth Token in URL (${param.name})`,
        detail,
      });
    }
  }

  // --- Check 2: Base64url strings >20 chars in query values (potential JWT/token) ---
  const b64urlRe = /^[A-Za-z0-9_-]{20,}$/;
  for (const param of params) {
    const paramLower = param.name.toLowerCase();
    // Skip params already caught above
    if (sensitiveParams.includes(paramLower)) continue;

    const decoded = decodeURIComponent(param.value);
    if (b64urlRe.test(decoded) && decoded.length >= 20) {
      // Check if it looks like a JWT
      const isJwt = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(decoded);
      if (isJwt) {
        findings.push({
          slug: `jwt-in-${paramLower}`,
          title: `DETECT: JWT Token in URL (${param.name})`,
          detail: `JWT token found in URL parameter "${param.name}"\nJWTs in URLs are logged everywhere and expose all claims in plaintext\nMove to Authorization header or POST body`,
        });
      } else if (decoded.length >= 32) {
        // Only flag non-JWT base64url if long enough to be a real token
        findings.push({
          slug: `b64-in-${paramLower}`,
          title: `DETECT: Potential Token in URL (${param.name})`,
          detail: `Long base64url-encoded value (${decoded.length} chars) in URL parameter "${param.name}"\nMay be a token, session ID, or API key — URL tokens leak via logs and Referer headers`,
        });
      }
    }
  }

  // --- Check 3: OAuth code in Location redirect header ---
  if ((code === 301 || code === 302 || code === 303 || code === 307 || code === 308)) {
    const location = respHeaders['location']?.[0] ?? '';
    if (location) {
      const locQueryIdx = location.indexOf('?');
      if (locQueryIdx !== -1) {
        const locQuery = location.substring(locQueryIdx + 1);
        const locParams = parseQuery(locQuery);
        for (const param of locParams) {
          const paramLower = param.name.toLowerCase();
          if ((paramLower === 'code' || paramLower === 'access_token' || paramLower === 'token' || paramLower === 'id_token') && param.value.length >= 10) {
            findings.push({
              slug: `redirect-${paramLower}`,
              title: `DETECT: Auth Token in Redirect URL (${param.name})`,
              detail: `Redirect Location header contains "${param.name}" parameter\nLocation: ${location.substring(0, 300)}\nTokens in redirect URLs are logged and may leak via Referer on the target page`,
            });
          }
        }
      }
    }
  }

  // --- Check 4: Referer header leaking tokens ---
  const referer = lowerHeaders(request.getHeaders())['referer']?.[0] ?? '';
  if (referer) {
    const refQueryIdx = referer.indexOf('?');
    if (refQueryIdx !== -1) {
      const refQuery = referer.substring(refQueryIdx + 1);
      const refParams = parseQuery(refQuery);
      for (const param of refParams) {
        const paramLower = param.name.toLowerCase();
        if (sensitiveParams.includes(paramLower) && param.value.length > 0) {
          if (paramLower === 'code' && param.value.length < 10) continue;
          findings.push({
            slug: `referer-${paramLower}`,
            title: `DETECT: Token Leaking via Referer (${param.name})`,
            detail: `Referer header contains sensitive parameter "${param.name}"\nReferer: ${referer.substring(0, 300)}\nThe token from a previous page is being sent to this host — cross-origin token leakage`,
          });
        }
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-auth-token-in-url:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\n${f.detail}\nNext step: Verify token sensitivity, check Referrer-Policy header, test if token is invalidated after use\nSkill: ~/.claude/skills/account-takeover/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
