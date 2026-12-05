/**
 * OpenHunt Detection: Interesting Response Code Patterns
 * ID: hunt-response-code-patterns
 * Category: Miscellaneous High-Value
 * Colour: #f59e0b
 * Dedup: per-host-path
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
  const method = request.getMethod();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip static assets to reduce noise
  if (/\.(css|js|png|jpg|jpeg|gif|ico|svg|woff2?|ttf|eot|map)$/i.test(path)) return;

  const findings = [];

  // --- Detection 1: 403 Forbidden with HTML body (may be bypassable) ---
  if (code === 403 && contentType.includes('html') && respBody.length > 50) {
    // Determine if it's a WAF, reverse proxy, or application 403
    const isWAF = /cloudflare|incapsula|sucuri|akamai|imperva|barracuda|fortiweb|modsecurity|mod_security/i.test(respBody);
    const isProxy = /nginx|apache|iis/i.test(respBody) && !respBody.includes('<form');

    findings.push({
      title: 'DETECT: 403 Forbidden with HTML Body',
      detail: `403 on ${method} ${path}\nBody length: ${respBody.length}\nSource: ${isWAF ? 'WAF (may be bypassable with encoding/header tricks)' : isProxy ? 'Reverse proxy (try path normalization bypass)' : 'Application-level (test alternate methods, headers, path traversal)'}\nBypass techniques: X-Original-URL, X-Rewrite-URL, URL encoding, path parameter injection, HTTP method override`,
      confidence: 'Medium',
    });
  }

  // --- Detection 2: 401 without WWW-Authenticate ---
  if (code === 401) {
    const wwwAuth = respHeaders['www-authenticate']?.[0];
    if (!wwwAuth) {
      findings.push({
        title: 'DETECT: 401 Without WWW-Authenticate',
        detail: `401 Unauthorized on ${method} ${path} with no WWW-Authenticate header\nThis is non-standard (RFC 7235 requires it) — may indicate ad-hoc auth that can be bypassed\nTest: try different auth schemes (Bearer, Basic, cookie-based), try without auth header entirely`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 3: Redirect with non-empty body ---
  if (code >= 301 && code <= 308) {
    const location = respHeaders['location']?.[0] ?? '';
    // Non-empty body on redirect is unusual — may leak sensitive data
    if (respBody.length > 200 && contentType.includes('html')) {
      findings.push({
        title: 'DETECT: Redirect with Substantial Body',
        detail: `${code} redirect to ${location.substring(0, 200)}\nResponse body: ${respBody.length} chars\nRedirects with large bodies may: leak data before redirect, indicate misconfigured middleware, or contain reflected content that never gets rendered`,
        confidence: 'Low',
      });
    }
  }

  // --- Detection 4: 500 Internal Server Error on non-error paths ---
  if (code === 500) {
    // Skip paths that commonly return errors during normal operation
    const isErrorPath = /\/(error|500|exception|debug|health|status)/i.test(path);
    if (!isErrorPath) {
      // Check if the error looks like it contains exploitable info
      const hasStack = /at\s+\w+|Traceback|Exception|Fatal error|goroutine/i.test(respBody);
      findings.push({
        title: 'DETECT: 500 Error on Normal Path',
        detail: `500 Internal Server Error on ${method} ${path}\nStack trace present: ${hasStack ? 'Yes — exploitable for information disclosure' : 'No'}\nUnhandled exceptions may indicate injection points — the input that caused this error likely reaches backend processing without validation`,
        confidence: hasStack ? 'Medium' : 'Low',
      });
    }
  }

  // --- Detection 5: 405 Method Not Allowed (method surface mapping) ---
  if (code === 405) {
    const allow = respHeaders['allow']?.[0] ?? '';
    findings.push({
      title: 'DETECT: Method Not Allowed (Surface Map)',
      detail: `405 on ${method} ${path}\nAllowed methods: ${allow || 'not specified'}\n${allow ? `Test allowed methods: ${allow}` : 'Try: GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD, TRACE'}\nMethod restriction may be bypassable with X-HTTP-Method-Override header`,
      confidence: 'Low',
    });
  }

  // --- Detection 6: 502/503 with backend information ---
  if ((code === 502 || code === 503) && respBody.length > 100) {
    const hasBackendInfo = /upstream|backend|proxy_pass|connect\(\) failed|no healthy upstream|connection refused/i.test(respBody);
    if (hasBackendInfo) {
      findings.push({
        title: `DETECT: ${code} Error Leaking Backend Info`,
        detail: `${code} error on ${path} with backend/proxy details\nEvidence: ${respBody.match(/(upstream|backend|proxy_pass|connect\(\) failed|no healthy upstream|connection refused)[^<\n]{0,100}/i)?.[0] ?? 'backend info detected'}\nExposes internal infrastructure topology`,
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-resp-codes:${host}:${method}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test bypass techniques for 403/401. Investigate 500 errors for injection points. Map allowed methods for 405.\nSkill: ~/.claude/skills/reverse-proxy-misconfiguration/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
