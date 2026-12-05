/**
 * OpenHunt Detection: Cross-Site Leak Surface
 * ID: hunt-cross-site-leak-surface
 * Category: XSS & Client-Side
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/cross-site-leaks/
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

  const code = response.getCode();
  if (code !== 200) return;

  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  if (!respContentType.includes('text/html')) return;

  const respBody = response.getBody()?.toText() ?? '';
  if (respBody.length > 500000) return;

  const host = request.getHost();
  const path = request.getPath();

  const findings = [];

  // --- Detection 1: Missing COOP header (window reference leaks) ---
  const coopHeader = respHeaders['cross-origin-opener-policy']?.[0] ?? '';
  if (!coopHeader) {
    findings.push({
      title: 'DETECT: Missing Cross-Origin-Opener-Policy',
      detail: 'No Cross-Origin-Opener-Policy header on HTML 200 response\nAllows cross-origin windows to retain a reference to this window via window.opener\nEnables window.length, window.closed, and frame counting leaks',
      confidence: 'Medium',
    });
  }

  // --- Detection 2: CORS wildcard without cache control (timing attack via cached CORS) ---
  const acao = respHeaders['access-control-allow-origin']?.[0] ?? '';
  const cacheControl = (respHeaders['cache-control']?.[0] ?? '').toLowerCase();
  if (acao === '*' && !cacheControl.includes('no-store')) {
    findings.push({
      title: 'DETECT: CORS Wildcard Without Cache Control',
      detail: `Access-Control-Allow-Origin: *\nCache-Control: ${cacheControl || '(missing)'}\nNo no-store directive — cross-origin timing attacks possible via cached CORS responses\nAttacker can measure response time differences to infer state`,
      confidence: 'Medium',
    });
  }

  // --- Detection 3: iFrame-resizer library (cross-origin size leak) ---
  const iframeResizerRe = /iframeResizer|iframe-resizer/i;
  if (iframeResizerRe.test(respBody)) {
    findings.push({
      title: 'DETECT: iFrame Resizer Library Detected',
      detail: 'Response contains iframeResizer or iframe-resizer library reference\nThis library communicates frame dimensions cross-origin via postMessage\nCan leak content size information to embedding pages',
      confidence: 'Medium',
    });
  }

  // --- Detection 4: Frameable state-dependent endpoints (frame counting leak) ---
  const xfo = respHeaders['x-frame-options'];
  const hasXFO = !!(xfo && xfo.length > 0);
  const cspHeader = (respHeaders['content-security-policy']?.[0] ?? '').toLowerCase();
  const hasFrameAncestors = cspHeader.includes('frame-ancestors');

  if (!hasXFO && !hasFrameAncestors) {
    const stateDependentPaths = /\/(search|profile|dashboard|account|settings|notifications|inbox|messages|preferences|admin|my[-_]?\w*)(\/|$|\?)/i;
    if (stateDependentPaths.test(path)) {
      findings.push({
        title: 'DETECT: Frameable State-Dependent Endpoint',
        detail: `Path: ${path}\nNo X-Frame-Options header\nNo CSP frame-ancestors directive\nState-dependent endpoint can be framed cross-origin\nAttacker can leak user state via frame counting, size, or timing oracles`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 5: Slow response timing candidates (timing oracle) ---
  const roundtrip = response.getRoundtripTime?.() ?? 0;
  const timingPaths = /\/(search|export|report|filter|query|find|lookup|autocomplete|suggest)(\/|$|\?)/i;
  if (roundtrip > 1000 && timingPaths.test(path)) {
    findings.push({
      title: 'DETECT: Slow Response Timing Oracle Candidate',
      detail: `Path: ${path}\nRoundtrip time: ${roundtrip}ms (>1000ms threshold)\nSlow search/query endpoint — cross-origin timing differences may leak whether results exist\nTest by comparing response times for known-valid vs invalid queries from a cross-origin page`,
      confidence: 'Low',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-cross-site-leak-surface:${host}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Attempt cross-origin leak exploitation using window references, frame counting, or timing oracles\nSkill: ~/.claude/skills/cross-site-leaks/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
