/**
 * OpenHunt Detection: CRLF Injection Surface
 * ID: hunt-crlf-injection-surface
 * Category: Injection
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/crlf-injection/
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
  const query = request.getQuery() ?? '';
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Skip binary content types
  if (
    respContentType.includes('image/') ||
    respContentType.includes('audio/') ||
    respContentType.includes('video/') ||
    respContentType.includes('font/')
  ) return;

  const findings = [];

  // --- Detection 1: CRLF sequences in URL (path + query) ---
  const fullUrl = path + (query ? '?' + query : '');

  const crlfPatterns = [
    { re: /%0d%0a/i, name: '%0d%0a (URL-encoded CRLF)' },
    { re: /%0a(?!%)/i, name: '%0a (URL-encoded LF)' },
    { re: /%0d(?!%)/i, name: '%0d (URL-encoded CR)' },
    { re: /%250d%250a/i, name: '%250d%250a (double-encoded CRLF)' },
    { re: /%250a/i, name: '%250a (double-encoded LF)' },
    { re: /%250d/i, name: '%250d (double-encoded CR)' },
    { re: /%u000d/i, name: '%u000d (Unicode CR)' },
    { re: /%u000a/i, name: '%u000a (Unicode LF)' },
    { re: /%E5%98%8A/i, name: '%E5%98%8A (UTF-8 multibyte LF bypass)' },
    { re: /%E5%98%8D/i, name: '%E5%98%8D (UTF-8 multibyte CR bypass)' },
    { re: /\\r\\n/, name: '\\r\\n literal in parameter' },
    { re: /\\n/, name: '\\n literal in parameter' },
  ];

  for (const { re, name } of crlfPatterns) {
    if (re.test(fullUrl)) {
      findings.push({
        title: `DETECT: CRLF Sequence in Request URL (${name})`,
        detail: `CRLF injection character sequence detected in URL: ${name}\nStatus: ${code}\nIf this value is reflected in a response header (e.g. Location, Set-Cookie), header injection is confirmed\nTest: inject header payloads — %0d%0aX-Injected: value%0d%0a\nTest Set-Cookie injection for session fixation\nTest Location injection for open redirect + CRLF chain`,
        confidence: 'Medium',
        slug: 'CRLFUrl',
      });
      break;
    }
  }

  // --- Detection 2: Header value reflection detection ---
  // Parse all query parameters
  const queryParams = [];
  if (query) {
    for (const pair of query.split('&')) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx !== -1) {
        try {
          const paramName = decodeURIComponent(pair.substring(0, eqIdx));
          const paramValue = decodeURIComponent(pair.substring(eqIdx + 1));
          queryParams.push({ name: paramName, value: paramValue });
        } catch (_) {
          // Malformed encoding — use raw
          queryParams.push({
            name: pair.substring(0, eqIdx),
            value: pair.substring(eqIdx + 1),
          });
        }
      }
    }
  }

  // Common values to skip (too generic to be meaningful reflections)
  const skipValues = new Set(['true', 'false', 'en', 'json', 'html', 'xml', 'text', 'get', 'post', '1', '0', 'null', 'undefined']);

  // Interesting response headers to check for reflection
  const interestingRespHeaders = [
    'location',
    'set-cookie',
    'content-type',
    'content-language',
    'access-control-allow-origin',
    'x-redirect-to',
    'x-location',
    'refresh',
  ];

  // Also check any x-custom-* headers
  const allRespHeaderNames = Object.keys(respHeaders);
  for (const hName of allRespHeaderNames) {
    if (hName.startsWith('x-') && !interestingRespHeaders.includes(hName)) {
      interestingRespHeaders.push(hName);
    }
  }

  for (const { name: paramName, value: paramValue } of queryParams) {
    // Skip short or common values
    if (paramValue.length < 3) continue;
    if (skipValues.has(paramValue.toLowerCase())) continue;
    if (/^\d+$/.test(paramValue)) continue; // Skip pure numeric values

    for (const hName of interestingRespHeaders) {
      const headerValues = respHeaders[hName];
      if (!headerValues) continue;

      for (const hVal of headerValues) {
        if (hVal.includes(paramValue)) {
          findings.push({
            title: `DETECT: Parameter Reflected in Response Header (${paramName} → ${hName})`,
            detail: `Query parameter "${paramName}" value is reflected verbatim in response header "${hName}"\nReflected value: ${paramValue.substring(0, 80)}\nThis is a header injection surface — test with CRLF sequences to inject new headers\nTest: ${paramName}=${encodeURIComponent(paramValue + '\r\nX-Injected: crlf-test')}\nTest: ${paramName}=${encodeURIComponent(paramValue + '\r\nSet-Cookie: sess=injected; HttpOnly')}\nTest Location-header injection for CRLF → open redirect chains`,
            confidence: 'High',
            slug: `HeaderReflect_${paramName.substring(0, 20)}_${hName}`,
          });
          break;
        }
      }
    }
  }

  // --- Detection 3: Redirect response with Location header containing param value ---
  const isRedirect = code >= 301 && code <= 308;
  if (isRedirect) {
    const locationHeader = respHeaders['location']?.[0] ?? '';
    if (locationHeader) {
      for (const { name: paramName, value: paramValue } of queryParams) {
        if (paramValue.length < 3) continue;
        if (skipValues.has(paramValue.toLowerCase())) continue;
        if (/^\d+$/.test(paramValue)) continue;

        if (locationHeader.includes(paramValue)) {
          findings.push({
            title: `DETECT: Redirect Location Reflects Parameter Value (${paramName})`,
            detail: `HTTP ${code} redirect: Location header reflects query parameter "${paramName}" value verbatim\nLocation: ${locationHeader.substring(0, 120)}\nReflected value: ${paramValue.substring(0, 80)}\nHigh-confidence CRLF injection surface — Location header reflection is the primary exploitation vector\nTest CRLF injection: ${paramName}=${encodeURIComponent(paramValue + '%0d%0aX-Injected: test')}\nTest Set-Cookie injection via Location reflection for session fixation\nTest XSS via javascript: URL if Location reflects user input without protocol check`,
            confidence: 'High',
            slug: `RedirectReflect_${paramName.substring(0, 20)}`,
          });
          break; // One redirect reflection finding per response
        }
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-crlf-injection-surface:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nSkill: ~/.claude/skills/crlf-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
