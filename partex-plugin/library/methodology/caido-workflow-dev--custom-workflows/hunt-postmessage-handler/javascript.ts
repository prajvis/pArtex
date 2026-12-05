/**
 * OpenHunt Detection: postMessage Handler Scanner
 * ID: hunt-postmessage-handler
 * Category: XSS & Client-Side
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/xss-injection/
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

  const body = response.getBody();
  if (!body) return;
  if (body.length > 500000) return;

  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only scan JavaScript and HTML responses
  const isJS = contentType.includes('javascript') || contentType.includes('ecmascript');
  const isHTML = contentType.includes('text/html');
  if (!isJS && !isHTML) return;

  const host = request.getHost();
  const path = request.getPath();
  const respBody = body.toText() ?? '';
  if (!respBody) return;

  const lines = respBody.split('\n');

  // Patterns that indicate a postMessage handler registration
  const handlerPatterns = [
    /addEventListener\s*\(\s*['"]message['"]/,
    /onmessage\s*=/,
  ];

  const findings = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    let matched = false;
    for (const pattern of handlerPatterns) {
      if (pattern.test(line)) {
        matched = true;
        break;
      }
    }
    if (!matched) continue;

    // Check ~30 lines proximity (15 before, 15 after) for origin validation
    const windowStart = Math.max(0, i - 15);
    const windowEnd = Math.min(lines.length - 1, i + 15);
    const proximityBlock = lines.slice(windowStart, windowEnd + 1).join('\n');

    const originCheckPattern = /(?:event|e|evt|msg)\.origin\b|\.origin\s*[!=]==?\s*['"`]/;
    const hasOriginCheck = originCheckPattern.test(proximityBlock);

    const handlerSnippet = line.trim().substring(0, 120);

    if (!hasOriginCheck) {
      findings.push({
        title: 'DETECT: postMessage Handler Without Origin Check',
        detail: `Line ${i + 1}: ${handlerSnippet}\nNo event.origin validation found within 30-line proximity\nAttacker-controlled window can send arbitrary messages to this handler via window.postMessage()`,
        confidence: 'High',
        slug: `noorigin-${i + 1}`,
      });
    } else {
      findings.push({
        title: 'DETECT: postMessage Handler With Origin Check',
        detail: `Line ${i + 1}: ${handlerSnippet}\nOrigin validation detected nearby — verify it is not bypassable (e.g., indexOf, includes, or regex without anchors)\nReview whether the origin whitelist is sufficiently restrictive`,
        confidence: 'Low',
        slug: `withorigin-${i + 1}`,
      });
    }
  }

  // Create findings
  for (const f of findings) {
    const dedupeKey = `detect:hunt-postmessage-handler:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Craft a cross-origin page that sends postMessage payloads to test for DOM XSS or logic abuse\nSkill: ~/.claude/skills/xss-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
