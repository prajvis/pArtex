/**
 * OpenHunt Detection: Content-Type Sniffing
 * ID: hunt-content-type-sniffing
 * Category: Headers & Security Configuration
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/xss-injection/
 * Community overlap: complements hunt-security-headers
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

  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const binaryTypes = ['image/', 'font/', 'audio/', 'video/', 'application/zip', 'application/pdf'];
  if (binaryTypes.some(t => contentType.includes(t))) return;

  const host = request.getHost();
  const path = request.getPath();
  const code = response.getCode();

  // Only care about successful responses
  if (code < 200 || code >= 400) return;

  const xcto = (respHeaders['x-content-type-options']?.[0] ?? '').toLowerCase();
  if (xcto.includes('nosniff')) return;

  const respBody = response.getBody()?.toText() ?? '';
  const findings = [];

  // Detection 1: Generic content types susceptible to sniffing
  const sniffableTypes = ['text/plain', 'application/octet-stream'];
  const isSniffableType = sniffableTypes.some(t => contentType.includes(t));

  // Detection 2: Path suggests user content
  const userContentPaths = /\/(upload|file|media|asset|attachment|download|static\/user|cdn|blob|image|doc|document)s?\//i;
  const isUserContentPath = userContentPaths.test(path);

  // Detection 3: Non-HTML content-type but body contains HTML-like content
  const isNonHtmlType = !contentType.includes('text/html') && !contentType.includes('application/xhtml');
  const hasHtmlContent = /<\s*(script|html|body|iframe|svg|img|object|embed|form)\b/i.test(respBody);
  const isHtmlSniffingRisk = isNonHtmlType && hasHtmlContent && respBody.length > 10;

  if (isSniffableType && isUserContentPath) {
    findings.push({
      title: 'DETECT: Content-Type Sniffing on User Content Path',
      detail: `Content-Type: ${contentType}\nPath: ${path}\nMissing X-Content-Type-Options: nosniff\nUser-uploaded content served with a generic content type — browsers may sniff the content as HTML, enabling stored XSS.`,
      confidence: 'High',
    });
  } else if (isSniffableType) {
    findings.push({
      title: 'DETECT: Content-Type Sniffing Risk',
      detail: `Content-Type: ${contentType}\nMissing X-Content-Type-Options: nosniff\nGeneric content type without sniffing protection — if user-influenced content is served, browsers may interpret it as HTML.`,
      confidence: 'Medium',
    });
  }

  if (isHtmlSniffingRisk && isUserContentPath) {
    findings.push({
      title: 'DETECT: HTML in Non-HTML Response on Upload Path',
      detail: `Content-Type: ${contentType}\nPath: ${path}\nMissing X-Content-Type-Options: nosniff\nResponse contains HTML tags (script, iframe, svg, etc.) but is served with a non-HTML content type on a user content path. Browsers may sniff and render as HTML.`,
      confidence: 'High',
    });
  } else if (isHtmlSniffingRisk) {
    findings.push({
      title: 'DETECT: HTML Content in Non-HTML Response',
      detail: `Content-Type: ${contentType}\nMissing X-Content-Type-Options: nosniff\nResponse body contains HTML-like content (script, iframe, svg, etc.) with a non-HTML content type. Without nosniff, browsers may render this as HTML.`,
      confidence: 'Medium',
    });
  }

  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-content-sniffing:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Upload a file with HTML/JS content and a benign extension. Access it directly and verify if the browser renders it as HTML. Test with SVG files containing embedded JavaScript.\nSkill: ~/.claude/skills/xss-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
