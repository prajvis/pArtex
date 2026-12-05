/**
 * OpenHunt Detection: Verb Tampering Surface
 * ID: hunt-verb-tampering-surface
 * Category: Request Manipulation (Derived)
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/hidden-parameters/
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
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqBody = request.getBody()?.toText() ?? '';
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());

  const findings = [];

  // --- Detection A: HTTP method override headers in request ---
  const methodOverrideHeaders = [
    { header: 'x-http-method-override', name: 'X-HTTP-Method-Override' },
    { header: 'x-method-override', name: 'X-Method-Override' },
    { header: 'x-http-method', name: 'X-HTTP-Method' },
  ];

  for (const { header, name } of methodOverrideHeaders) {
    const overrideValue = reqHeaders[header]?.[0];
    if (overrideValue) {
      findings.push({
        type: 'method-override',
        title: 'DETECT: HTTP Method Override Header (' + name + ')',
        detail: 'Request contains method override header: ' + name + ': ' + overrideValue + '\nOriginal method: ' + method + '\nMethod override headers allow bypassing WAF rules and server-side ACLs that validate the HTTP method\nTest: send DELETE/PUT/PATCH via POST with override header to bypass method-level access controls',
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection A2: _method= parameter (Rails/Laravel method spoofing) ---
  const methodParamInQuery = /[?&]_method=([A-Z]+)/i.exec('?' + query);
  const methodParamInBody = /(?:^|&)_method=([A-Z]+)/i.exec(reqBody);
  const methodParam = methodParamInQuery || methodParamInBody;

  if (methodParam) {
    const spoofedMethod = methodParam[1].toUpperCase();
    findings.push({
      type: 'method-override',
      title: 'DETECT: _method= Parameter (Rails/Laravel Method Spoofing)',
      detail: '_method= parameter present: spoofed method is ' + spoofedMethod + '\nOriginal HTTP method: ' + method + '\nRails and Laravel honor _method= in form bodies and query strings\nTest: POST with _method=DELETE or _method=PATCH to access method-restricted endpoints',
      confidence: 'High',
    });
  }

  // --- Detection B: URL override headers in request ---
  const urlOverrideHeaders = [
    { header: 'x-original-url', name: 'X-Original-URL' },
    { header: 'x-rewrite-url', name: 'X-Rewrite-URL' },
    { header: 'x-override-url', name: 'X-Override-URL' },
  ];

  for (const { header, name } of urlOverrideHeaders) {
    const overrideValue = reqHeaders[header]?.[0];
    if (overrideValue) {
      findings.push({
        type: 'url-override',
        title: 'DETECT: URL Override Header (' + name + ')',
        detail: 'Request contains URL override header: ' + name + ': ' + overrideValue + '\nIIS and Symfony/Django routing may honor this header to rewrite the request path\nAllows access to path-ACL-restricted endpoints by specifying /admin while the path is /' + '\nTest: combine with method override for full verb + path bypass',
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection C: 405 Method Not Allowed on API paths ---
  if (code === 405) {
    const apiPathPattern = /\/(api|v[1-9]\d*|rest|graphql|rpc|service|endpoint)\//i;
    if (apiPathPattern.test(path)) {
      const allowHeader = respHeaders['allow']?.[0] ?? respHeaders['Allow']?.[0] ?? '';
      const allowedMethods = allowHeader ? allowHeader : '(Allow header not present)';

      findings.push({
        type: '405-mapping',
        title: 'DETECT: 405 Method Not Allowed on API Path',
        detail: '405 response on API path: ' + path + '\nAllowed methods: ' + allowedMethods + '\nA 405 confirms the endpoint exists and accepts other HTTP methods\nTest all methods in the Allow header — especially PUT, DELETE, PATCH — for unprotected functionality',
        confidence: 'High',
      });
    }
  }

  // --- Detection D: Allow header listing multiple methods ---
  const rawAllow = respHeaders['allow']?.[0] ?? respHeaders['Allow']?.[0] ?? '';
  if (rawAllow) {
    const methods = rawAllow.split(',').map(m => m.trim().toUpperCase()).filter(Boolean);
    const dangerousMethods = methods.filter(m => ['PUT', 'DELETE', 'PATCH', 'TRACE', 'CONNECT'].includes(m));

    if (dangerousMethods.length > 0 && code !== 405) {
      // 405 is already covered above — only flag on non-405 responses (e.g., OPTIONS 200)
      findings.push({
        type: 'method-listing',
        title: 'DETECT: Allow Header Lists Dangerous Methods',
        detail: 'Response Allow header lists methods including: ' + dangerousMethods.join(', ') + '\nFull Allow: ' + rawAllow + '\nTest each listed method for unprotected endpoints — PUT/DELETE/PATCH may bypass authorization\nCheck for TRACE method enabling XST (Cross-Site Tracing) attacks',
        confidence: 'Medium',
      });
    }
  }

  // --- Detection D2: Access-Control-Allow-Methods listing unexpected methods ---
  const corsAllowMethods = respHeaders['access-control-allow-methods']?.[0] ?? '';
  if (corsAllowMethods) {
    const corsMethods = corsAllowMethods.split(',').map(m => m.trim().toUpperCase()).filter(Boolean);
    const unexpectedCorsMethods = corsMethods.filter(m => ['PUT', 'DELETE', 'PATCH'].includes(m));

    // Flag when path looks like a read-only resource but CORS exposes write methods
    const isLikelyReadPath = /\/(articles|posts|products|users|items|docs|pages|reports)\b/i.test(path) && method === 'GET';

    if (unexpectedCorsMethods.length > 0 && isLikelyReadPath) {
      findings.push({
        type: 'method-listing',
        title: 'DETECT: CORS Exposes Write Methods on Read Endpoint',
        detail: 'Access-Control-Allow-Methods: ' + corsAllowMethods + '\nPath ' + path + ' appears read-only (GET) but CORS exposes: ' + unexpectedCorsMethods.join(', ') + '\nThe CORS policy advertises write access that may not be protected by server-side authorization\nTest PUT/PATCH/DELETE directly and from cross-origin — the same CORS policy applies',
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = 'detect:hunt-verb-tampering-surface:' + host + ':' + path + ':' + slug;

    await sdk.findings.create({
      title: f.title,
      description: 'Host: ' + host + '\nPath: ' + path + '\nMethod: ' + method + '\nConfidence: ' + f.confidence + '\n' + f.detail + '\nSkill: ~/.claude/skills/hidden-parameters/',
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
