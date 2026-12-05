/**
 * OpenHunt Detection: Headless Browser Surface
 * ID: hunt-headless-browser-surface
 * Category: Server-Side Request
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/headless-browser-exploitation/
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
  const port = request.getPort();
  const query = (request.getQuery() ?? '').toLowerCase();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const status = response.getCode();
  const pathLower = path.toLowerCase();

  // Skip binary responses (except for path-based detection)
  const isBinary = /^(image|audio|video|font)\//i.test(respContentType);

  const respBody = isBinary ? '' : (response.getBody()?.toText() ?? '');
  const respBodyLower = respBody.toLowerCase();

  const findings = [];

  // --- Detection 1: Headless renderer signatures in response ---
  if (!isBinary && respBody) {
    const rendererSignatures = [
      { name: 'wkhtmltopdf', re: /wkhtmltopdf/i },
      { name: 'PhantomJS', re: /phantomjs/i },
      { name: 'HeadlessChrome', re: /headlesschrome/i },
      { name: 'PDFReactor', re: /pdfreact(o|e)r/i },
      { name: 'Prince', re: /prince\s*(xml|pdf)?/i },
      { name: 'Puppeteer', re: /puppeteer/i },
      { name: 'Playwright', re: /playwright/i },
    ];
    const matched = rendererSignatures.filter(s => s.re.test(respBody));
    if (matched.length > 0) {
      findings.push({
        title: `DETECT: Headless Browser — Renderer Signature (${matched.map(m => m.name).join(', ')})`,
        detail: `Renderer signatures found: ${matched.map(m => m.name).join(', ')}\nServer uses a headless browser or PDF renderer — test for SSRF, local file read, and HTML injection`,
        confidence: 'High',
        slug: 'renderer-sig',
      });
    }
  }

  // --- Detection 2: Local file read via renderer ---
  if (!isBinary && respBody) {
    const fileLeakPatterns = [
      { name: '/etc/passwd', re: /root:x:0:0/ },
      { name: '/etc/passwd (daemon)', re: /daemon:x:/ },
      { name: '/bin/bash reference', re: /\/bin\/bash/ },
      { name: 'Private Key', re: /PRIVATE KEY/ },
      { name: 'Certificate', re: /BEGIN CERTIFICATE/ },
      { name: 'DB_PASSWORD', re: /DB_PASSWORD/ },
      { name: 'AWS_SECRET', re: /AWS_SECRET/ },
    ];
    const matched = fileLeakPatterns.filter(p => p.re.test(respBody));
    if (matched.length > 0) {
      findings.push({
        title: `DETECT: Headless Browser — Local File Read Indicators`,
        detail: `Sensitive content found in response: ${matched.map(m => m.name).join(', ')}\nResponse may contain data from local file reads via a headless renderer`,
        confidence: 'High',
        slug: 'local-file-read',
      });
    }
  }

  // --- Detection 3: HTML injection in rendered output ---
  const renderPaths = /\/(pdf|print|export|render|screenshot|generate|report|invoice|convert|thumbnail)(\/|$|\?)/i;
  if (renderPaths.test(path)) {
    const reqBodyText = (request.getBody()?.toText() ?? '');
    const queryString = request.getQuery() ?? '';
    const combined = reqBodyText + queryString;
    const htmlTags = ['<iframe', '<img', '<link', '<script', '<svg', '<object'];
    const injectedTags = htmlTags.filter(tag => combined.toLowerCase().includes(tag));
    if (injectedTags.length > 0) {
      findings.push({
        title: `DETECT: Headless Browser — HTML Injection in Render Request`,
        detail: `HTML tags in request parameters: ${injectedTags.join(', ')}\nPath: ${path}\nHTML injection into renderer endpoints can lead to SSRF, XSS, and local file exfiltration`,
        confidence: 'High',
        slug: 'html-injection',
      });
    }
  }

  // --- Detection 4: PDF/screenshot export endpoints ---
  if (renderPaths.test(path) && (method === 'POST' || query)) {
    findings.push({
      title: 'DETECT: Headless Browser — PDF/Export Endpoint',
      detail: `Path: ${path}\nMethod: ${method}\nEndpoint appears to generate PDF/screenshots — test for SSRF via injected URLs, local file read via file:// protocol, and HTML injection`,
      confidence: 'Medium',
      slug: 'export-endpoint',
    });
  }

  // --- Detection 5: Link preview features ---
  if (method === 'GET') {
    const previewParams = ['url', 'link', 'preview', 'unfurl', 'fetch', 'embed', 'oembed', 'og_url'];
    const queryParams = new URLSearchParams(query);
    const matchedParams = previewParams.filter(p => queryParams.has(p));
    if (matchedParams.length > 0) {
      findings.push({
        title: `DETECT: Headless Browser — Link Preview Parameters (${matchedParams.join(', ')})`,
        detail: `Link preview parameters found: ${matchedParams.join(', ')}\nLink preview features often use headless browsers to fetch and render external URLs — test for SSRF`,
        confidence: 'Medium',
        slug: 'link-preview',
      });
    }
  }

  // --- Detection 6: Exposed debug ports ---
  if ((port === 9222 || port === 9229) && status >= 200 && status < 400) {
    findings.push({
      title: `DETECT: Headless Browser — Exposed Debug Port (${port})`,
      detail: `Port: ${port}\nStatus: ${status}\nChrome DevTools Protocol or Node.js inspector debug port is exposed — allows remote code execution and full browser control`,
      confidence: 'High',
      slug: 'debug-port',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-headless-browser-surface:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Inject file:// URLs, HTML payloads, or out-of-band callbacks to confirm headless browser exploitation\nSkill: ~/.claude/skills/headless-browser-exploitation/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
