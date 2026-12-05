/**
 * OpenHunt Detection: SSRF Parameter Mapper
 * ID: hunt-ssrf-parameter-mapper
 * Category: SSRF & Request Manipulation
 * Colour: #f59e0b
 * Dedup: per-host + param name
 * Skill refs: ~/.claude/skills/server-side-request-forgery/
 * Community overlap: gap-sus-params (complements — gap-sus-params flags known SSRF param names; this detects when parameter VALUES look like URLs regardless of param name)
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
  const method = request.getMethod();
  const path = request.getPath();
  const query = request.getQuery() ?? '';
  const reqHeaders = lowerHeaders(request.getHeaders());
  const contentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Known SSRF/URL-accepting parameter names
  const ssrfParamNames = new Set([
    'url', 'uri', 'path', 'dest', 'destination', 'redirect', 'return',
    'returnto', 'return_url', 'callback', 'fetch', 'load', 'file', 'open',
    'src', 'source', 'feed', 'webhook', 'endpoint', 'target', 'proxy',
    'forward', 'host', 'site', 'domain', 'img', 'image_url', 'next',
    'continue', 'go', 'link'
  ]);

  // URL-like value patterns
  const urlValuePattern = /^(https?:\/\/|\/\/|ftp:\/\/)/i;
  const domainLikePattern = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z]{2,})+/i;

  const findings = [];

  const checkParam = (name, value, location) => {
    if (!name || !value) return;
    const nameLower = name.toLowerCase();
    const hasUrlValue = urlValuePattern.test(value) || domainLikePattern.test(value);
    const hasSSRFName = ssrfParamNames.has(nameLower);

    if (!hasUrlValue && !hasSSRFName) return;

    let confidence = 'Low';
    let detail = '';

    if (hasSSRFName && hasUrlValue) {
      confidence = 'High';
      detail = `Parameter "${name}" has SSRF-associated name AND URL-like value: ${value.substring(0, 200)}`;
    } else if (hasUrlValue) {
      confidence = 'Medium';
      detail = `Parameter "${name}" has URL-like value regardless of name: ${value.substring(0, 200)}`;
    } else {
      // hasSSRFName only — gap-sus-params already covers this, skip
      return;
    }

    findings.push({
      title: `DETECT: SSRF Parameter (${name})`,
      detail: `Location: ${location}\n${detail}`,
      confidence: confidence,
      paramName: nameLower,
    });
  };

  // --- Scan query parameters ---
  try {
    const params = new URLSearchParams(query);
    for (const [name, value] of params.entries()) {
      checkParam(name, value, 'query');
    }
  } catch (_) {}

  // --- Scan POST body (form-urlencoded) ---
  if (contentType.includes('application/x-www-form-urlencoded')) {
    try {
      const bodyText = request.getBody()?.toText() ?? '';
      if (bodyText) {
        const params = new URLSearchParams(bodyText);
        for (const [name, value] of params.entries()) {
          checkParam(name, value, 'body.form');
        }
      }
    } catch (_) {}
  }

  // --- Scan POST body (JSON) ---
  if (contentType.includes('application/json')) {
    try {
      const bodyText = request.getBody()?.toText() ?? '';
      if (bodyText) {
        const json = JSON.parse(bodyText);
        const scanObj = (obj, prefix) => {
          if (!obj || typeof obj !== 'object') return;
          for (const [key, val] of Object.entries(obj)) {
            if (typeof val === 'string') {
              checkParam(key, val, `body.json${prefix ? '.' + prefix : ''}`);
            } else if (typeof val === 'object' && val !== null && !Array.isArray(val)) {
              scanObj(val, prefix ? prefix + '.' + key : key);
            }
          }
        };
        scanObj(json, '');
      }
    } catch (_) {}
  }

  // --- Create findings (dedup per-host + param name) ---
  const seen = new Set();
  for (const f of findings) {
    if (seen.has(f.paramName)) continue;
    seen.add(f.paramName);

    const dedupeKey = `detect:hunt-ssrf-param:${host}:${f.paramName}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test with out-of-band interaction (e.g., Burp Collaborator, interactsh) to confirm SSRF\nSkill: ~/.claude/skills/server-side-request-forgery/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
