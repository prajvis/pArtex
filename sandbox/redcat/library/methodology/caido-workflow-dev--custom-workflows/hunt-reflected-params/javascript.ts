/**
 * OpenHunt Detection: Reflected Parameter Detector
 * ID: hunt-reflected-params
 * Category: XSS & Client-Side
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/xss-injection/
 * Community overlap: owasptop25 (complements by detecting actual parameter value reflection rather than just parameter name presence)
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

  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only check HTML responses
  if (!respContentType.includes('text/html')) return;

  const respBody = response.getBody()?.toText() ?? '';

  // Guard body size: skip if body > 500KB
  if (respBody.length > 500000) return;
  if (respBody.length === 0) return;

  const host = request.getHost();
  const path = request.getPath();

  // Common words to ignore
  const COMMON_WORDS = new Set([
    'the', 'a', 'an', 'is', 'are', 'was', 'were', 'be', 'been', 'being',
    'have', 'has', 'had', 'do', 'does', 'did', 'will', 'would', 'could',
    'should', 'may', 'might', 'shall', 'can', 'need', 'dare', 'ought',
    'true', 'false', 'null', 'undefined', 'none', 'yes', 'no',
    'and', 'or', 'not', 'but', 'for', 'with', 'from', 'this', 'that',
    'then', 'than', 'when', 'where', 'what', 'which', 'who', 'whom',
    'how', 'all', 'each', 'every', 'both', 'few', 'more', 'most',
    'other', 'some', 'such', 'only', 'same', 'so', 'just', 'also',
    'very', 'well', 'back', 'even', 'still', 'here', 'there',
    'page', 'home', 'index', 'main', 'default', 'test', 'data',
    'type', 'text', 'html', 'json', 'form', 'name', 'value',
    'content', 'title', 'body', 'head', 'link', 'meta', 'span',
  ]);

  // Collect parameters: query string + POST body (form-urlencoded)
  const params = [];

  // Parse query string parameters
  const queryString = request.getQuery();
  if (queryString) {
    const queryNoBang = queryString.startsWith('?') ? queryString.slice(1) : queryString;
    const searchParams = new URLSearchParams(queryNoBang);
    for (const [name, value] of searchParams) {
      params.push({ name, value });
    }
  }

  // Parse POST body parameters if form-urlencoded
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
  if (reqContentType.includes('application/x-www-form-urlencoded')) {
    const reqBody = request.getBody()?.toText() ?? '';
    if (reqBody) {
      const bodyParams = new URLSearchParams(reqBody);
      for (const [name, value] of bodyParams) {
        params.push({ name, value });
      }
    }
  }

  if (params.length === 0) return;

  let findingCount = 0;

  for (const { name: paramName, value: rawValue } of params) {
    if (findingCount >= 5) break;

    const decodedValue = decodeURIComponent(rawValue);

    // Skip empty values
    if (!decodedValue || decodedValue.trim().length === 0) continue;

    // Skip values shorter than 4 chars (too noisy)
    if (decodedValue.length < 4) continue;

    // Skip purely numeric values
    if (/^\d+$/.test(decodedValue)) continue;

    // Skip common words
    if (COMMON_WORDS.has(decodedValue.toLowerCase())) continue;

    // Check if the decoded value appears verbatim in the response body
    if (!respBody.includes(decodedValue)) continue;

    const dedupeKey = `detect:hunt-reflected-params:${host}:${path}:${paramName}`;

    // Determine HTML context hint
    const idx = respBody.indexOf(decodedValue);
    const surrounding = respBody.substring(Math.max(0, idx - 30), idx + decodedValue.length + 30);
    const inTag = /<[^>]*$/.test(respBody.substring(Math.max(0, idx - 100), idx));
    const inAttr = /=\s*["'][^"']*$/.test(respBody.substring(Math.max(0, idx - 60), idx));
    const contextHint = inAttr ? 'inside HTML attribute' : inTag ? 'inside HTML tag' : 'in HTML body';

    const truncatedValue = decodedValue.length > 80 ? decodedValue.substring(0, 80) + '...' : decodedValue;

    await sdk.findings.create({
      title: 'DETECT: Reflected Parameter',
      description: `Host: ${host}\nPath: ${path}\nParameter: ${paramName}\nReflected value: ${truncatedValue}\nContext: ${contextHint}\nSurrounding: ...${surrounding.replace(/\n/g, ' ')}...\n\nThe parameter value is reflected verbatim in the HTML response. Test for XSS by injecting HTML/JS payloads.\nNext step: Attempt XSS with context-appropriate payloads (e.g., <script>, " onmouseover=, javascript: schemes)\nSkill: ~/.claude/skills/xss-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });

    findingCount++;
  }
}
