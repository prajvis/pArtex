/**
 * OpenHunt Detection: CSS Injection Surface
 * ID: hunt-css-injection-surface
 * Category: XSS & Client-Side
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/css-injection/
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
  const query = request.getQuery() ?? '';
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Skip binary responses
  if (/^(image|audio|video|font)\//i.test(respContentType)) return;

  const respBody = response.getBody()?.toText() ?? '';
  const respBodyLower = respBody.toLowerCase();
  const isHtml = respContentType.includes('text/html');
  const isJs = respContentType.includes('javascript');
  const pathLower = path.toLowerCase();

  const findings = [];

  // --- Detection 1: CSS style context reflection ---
  if (isHtml && query) {
    const styleParamNames = ['color', 'theme', 'font', 'background', 'style', 'css'];
    const queryParams = new URLSearchParams(query);
    const matchedParams = styleParamNames.filter(p => queryParams.has(p));
    if (matchedParams.length > 0) {
      const hasStyleContext = respBodyLower.includes('<style') || respBodyLower.includes('style=');
      if (hasStyleContext) {
        findings.push({
          title: `DETECT: CSS Injection — Style Context Reflection (${matchedParams.join(', ')})`,
          detail: `Query params with style-related names: ${matchedParams.join(', ')}\nResponse contains <style> or style= attributes\nIf parameter values are reflected into CSS context, injection is possible`,
          confidence: 'Medium',
          slug: 'style-context',
        });
      }
    }
  }

  // --- Detection 2: CSS @import url() callbacks ---
  if (respBody && (isHtml || isJs || respContentType.includes('text/css'))) {
    const importPattern = /@import\s+url\s*\(/i;
    if (importPattern.test(respBody)) {
      findings.push({
        title: 'DETECT: CSS Injection — @import url() in Response',
        detail: `Response contains @import url() directive\nIf user input can influence the imported URL, it enables CSS-based data exfiltration and SSRF`,
        confidence: 'Medium',
        slug: 'import-url',
      });
    }
  }

  // --- Detection 3: CSS exfiltration patterns ---
  if (respBody) {
    if (respBodyLower.includes('input[value^=') && respBodyLower.includes('url(')) {
      findings.push({
        title: 'DETECT: CSS Injection — Data Exfiltration Pattern',
        detail: `Response contains input[value^=...] combined with url()\nThis is a known CSS-based data exfiltration technique that leaks input values character-by-character via background requests`,
        confidence: 'High',
        slug: 'css-exfiltration',
      });
    }
  }

  // --- Detection 4: PDF generator endpoints (CSS-based SSRF candidate) ---
  const pdfPaths = /\/(pdf|export|report|generate|render|print)(\/|$|\?)/i;
  if (method === 'POST' && pdfPaths.test(path)) {
    findings.push({
      title: 'DETECT: CSS Injection — PDF Generator Endpoint (SSRF via CSS)',
      detail: `POST to PDF/export path: ${path}\nPDF generators that process HTML+CSS are vulnerable to SSRF via @import url(), background: url(), and @font-face src`,
      confidence: 'Medium',
      slug: 'pdf-css-ssrf',
    });
  }

  // --- Detection 5: Style-permissive CSP ---
  const csp = respHeaders['content-security-policy']?.[0] ?? '';
  if (csp) {
    const hasScriptSrc = csp.includes('script-src');
    const hasStyleSrc = csp.includes('style-src');
    const styleUnsafeInline = /style-src[^;]*unsafe-inline/i.test(csp);
    if (hasScriptSrc && (!hasStyleSrc || styleUnsafeInline)) {
      findings.push({
        title: 'DETECT: CSS Injection — Style-Permissive CSP',
        detail: `CSP: ${csp.substring(0, 200)}\n${!hasStyleSrc ? 'No style-src directive — defaults to default-src but CSS injection may still be possible' : 'style-src allows unsafe-inline'}\nCSP blocks script execution but permits inline styles — CSS injection can still exfiltrate data`,
        confidence: 'Medium',
        slug: 'permissive-csp',
      });
    }
  }

  // --- Detection 6: Theme customization endpoints ---
  if (method === 'POST') {
    const reqBodyText = (request.getBody()?.toText() ?? '').toLowerCase();
    const themeFields = ['color', 'theme', 'font', 'background', 'border', 'css', 'style'];
    const matchedFields = themeFields.filter(f =>
      reqBodyText.includes(f + '=') || reqBodyText.includes('"' + f + '"')
    );
    if (matchedFields.length > 0) {
      findings.push({
        title: `DETECT: CSS Injection — Theme Customization Endpoint (${matchedFields.join(', ')})`,
        detail: `POST with style/theme fields: ${matchedFields.join(', ')}\nTheme customization endpoints that accept CSS values may allow injection of arbitrary CSS including data exfiltration payloads`,
        confidence: 'Medium',
        slug: 'theme-endpoint',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-css-injection-surface:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Inject CSS payloads (attribute selectors, @import, background url()) to confirm injection and test data exfiltration\nSkill: ~/.claude/skills/css-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
