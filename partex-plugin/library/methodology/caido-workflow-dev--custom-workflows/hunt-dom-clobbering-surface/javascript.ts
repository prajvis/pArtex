/**
 * OpenHunt Detection: DOM Clobbering Surface
 * ID: hunt-dom-clobbering-surface
 * Category: XSS & Client-Side
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/dom-clobbering/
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
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // HTML responses only
  if (!respContentType.includes('text/html')) return;

  const respBody = response.getBody()?.toText() ?? '';
  const respBodyLower = respBody.toLowerCase();

  const findings = [];

  // --- Detection 1: Clobberable id/name attributes ---
  const clobberableTags = /< *(a|form|img|input|embed|object)\b[^>]*\b(id|name)\s*=/gi;
  const clobberMatches = respBody.match(clobberableTags);
  if (clobberMatches && clobberMatches.length > 0) {
    const count = clobberMatches.length;
    const sample = clobberMatches.slice(0, 3).map(m => m.substring(0, 80)).join(' | ');
    findings.push({
      title: 'DETECT: DOM Clobbering — Clobberable id/name Attributes',
      detail: `Found ${count} HTML element(s) with id/name attributes on clobberable tags (a, form, img, input, embed, object)\nSamples: ${sample}\nThese can override DOM global properties when injected via HTML sanitizers`,
      confidence: 'Low',
      slug: 'clobberable-attrs',
    });
  }

  // --- Detection 2: DOMPurify sanitizer ---
  if (
    respBodyLower.includes('dompurify') ||
    respBodyLower.includes('purify.min.js')
  ) {
    findings.push({
      title: 'DETECT: DOM Clobbering — DOMPurify Sanitizer Present',
      detail: `DOMPurify detected in response\nDOMPurify allows safe HTML elements with id/name attributes by default — DOM clobbering bypasses sanitization without triggering XSS filters`,
      confidence: 'Medium',
      slug: 'dompurify',
    });
  }

  // --- Detection 3: DOM global variable access patterns ---
  const domGlobalPatterns = [
    { name: 'window.X.src', re: /window\.\w+\.src/ },
    { name: 'window.X.href', re: /window\.\w+\.href/ },
    { name: 'document.X.innerHTML', re: /document\.\w+\.innerHTML/ },
    { name: 'document.X.url', re: /document\.\w+\.url/i },
  ];
  const matchedGlobals = domGlobalPatterns.filter(p => p.re.test(respBody));
  if (matchedGlobals.length > 0) {
    findings.push({
      title: `DETECT: DOM Clobbering — Global Variable Access (${matchedGlobals.map(m => m.name).join(', ')})`,
      detail: `DOM global access patterns found: ${matchedGlobals.map(m => m.name).join(', ')}\nCode that reads properties from named DOM elements can be hijacked by injecting elements with matching id/name attributes`,
      confidence: 'Medium',
      slug: 'dom-global-access',
    });
  }

  // --- Detection 4: postMessage + innerHTML sink ---
  if (
    respBodyLower.includes('addeventlistener') &&
    respBodyLower.includes('message') &&
    respBodyLower.includes('innerhtml')
  ) {
    findings.push({
      title: 'DETECT: DOM Clobbering — postMessage + innerHTML Sink',
      detail: `Response contains addEventListener, message, and innerHTML\npostMessage handlers that write to innerHTML are exploitable via DOM clobbering when combined with HTML injection`,
      confidence: 'High',
      slug: 'postmessage-innerhtml',
    });
  }

  // --- Detection 5: HTML injection points ---
  if (method === 'POST') {
    const reqBodyText = (request.getBody()?.toText() ?? '').toLowerCase();
    const htmlInputParams = ['content', 'body', 'text', 'comment', 'bio', 'description', 'message'];
    const hasHtmlParam = htmlInputParams.some(p =>
      reqBodyText.includes(p + '=') || reqBodyText.includes('"' + p + '"')
    );
    if (hasHtmlParam && respContentType.includes('text/html')) {
      findings.push({
        title: 'DETECT: DOM Clobbering — HTML Injection Point (POST with Content Params)',
        detail: `POST request with content/body/text/comment/bio/description/message parameters returning HTML\nIf user-supplied HTML is rendered with a sanitizer that permits id/name attributes, DOM clobbering is possible`,
        confidence: 'Medium',
        slug: 'html-injection-point',
      });
    }
  }

  // --- Detection 6: Strict-dynamic CSP with nonce ---
  const csp = respHeaders['content-security-policy']?.[0] ?? '';
  if (csp.includes('strict-dynamic') && /nonce-/.test(csp)) {
    findings.push({
      title: 'DETECT: DOM Clobbering — strict-dynamic CSP with Nonce',
      detail: `CSP: ${csp.substring(0, 200)}\nstrict-dynamic with nonce blocks inline scripts but DOM clobbering can hijack trusted script behaviour by overriding global DOM references`,
      confidence: 'Medium',
      slug: 'strict-dynamic-nonce',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-dom-clobbering-surface:${host}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Inject HTML elements with crafted id/name attributes to override DOM globals and achieve XSS or data exfiltration\nSkill: ~/.claude/skills/dom-clobbering/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
