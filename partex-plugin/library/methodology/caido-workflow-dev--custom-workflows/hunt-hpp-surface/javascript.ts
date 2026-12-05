/**
 * OpenHunt Detection: HTTP Parameter Pollution Surface
 * ID: hunt-hpp-surface
 * Category: SSRF & Request Manipulation
 * Colour: #6b7280
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/http-parameter-pollution/
 * Community overlap: gap-sus-params (no overlap — gap-sus-params identifies suspicious param names; this identifies structural duplication)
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
  const query = request.getQuery() ?? '';
  const reqHeaders = lowerHeaders(request.getHeaders());
  const contentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();

  const findings = [];

  // --- Parse query string for duplicate parameter names ---
  const queryDuplicates = new Map();
  if (query) {
    try {
      const pairs = query.split('&');
      const queryParamCounts = new Map();
      for (const pair of pairs) {
        const eqIdx = pair.indexOf('=');
        const name = eqIdx >= 0 ? pair.substring(0, eqIdx) : pair;
        if (!name) continue;
        const lower = name.toLowerCase();
        queryParamCounts.set(lower, (queryParamCounts.get(lower) || 0) + 1);
      }
      for (const [name, count] of queryParamCounts.entries()) {
        if (count >= 2) {
          queryDuplicates.set(name, count);
        }
      }
    } catch (_) {}
  }

  // --- Parse form-urlencoded body for duplicate parameter names ---
  const bodyDuplicates = new Map();
  let bodyParamNames = new Set();
  if (contentType.includes('application/x-www-form-urlencoded')) {
    try {
      const bodyText = request.getBody()?.toText() ?? '';
      if (bodyText) {
        const pairs = bodyText.split('&');
        const bodyParamCounts = new Map();
        for (const pair of pairs) {
          const eqIdx = pair.indexOf('=');
          const name = eqIdx >= 0 ? pair.substring(0, eqIdx) : pair;
          if (!name) continue;
          const lower = name.toLowerCase();
          bodyParamCounts.set(lower, (bodyParamCounts.get(lower) || 0) + 1);
          bodyParamNames.add(lower);
        }
        for (const [name, count] of bodyParamCounts.entries()) {
          if (count >= 2) {
            bodyDuplicates.set(name, count);
          }
        }
      }
    } catch (_) {}
  }

  // --- Check for query+body pollution (same param in both) ---
  const queryBodyOverlap = [];
  if (query && bodyParamNames.size > 0) {
    try {
      const queryNames = new Set();
      const pairs = query.split('&');
      for (const pair of pairs) {
        const eqIdx = pair.indexOf('=');
        const name = eqIdx >= 0 ? pair.substring(0, eqIdx) : pair;
        if (name) queryNames.add(name.toLowerCase());
      }
      for (const name of queryNames) {
        if (bodyParamNames.has(name)) {
          queryBodyOverlap.push(name);
        }
      }
    } catch (_) {}
  }

  // --- Build findings ---
  if (queryDuplicates.size > 0) {
    const paramList = Array.from(queryDuplicates.entries()).map(([n, c]) => `${n} (x${c})`).join(', ');
    findings.push({
      title: `DETECT: Duplicate Query Parameters`,
      detail: `Duplicate parameters in query string: ${paramList}\nDifferent server frameworks handle duplicate parameters differently (first, last, array, comma-joined) — this can be exploited for HPP`,
      confidence: 'Medium',
    });
  }

  if (bodyDuplicates.size > 0) {
    const paramList = Array.from(bodyDuplicates.entries()).map(([n, c]) => `${n} (x${c})`).join(', ');
    findings.push({
      title: `DETECT: Duplicate Body Parameters`,
      detail: `Duplicate parameters in POST body: ${paramList}\nBackend may process first or last occurrence differently from frontend validation`,
      confidence: 'Medium',
    });
  }

  if (queryBodyOverlap.length > 0) {
    findings.push({
      title: `DETECT: Query+Body Parameter Pollution`,
      detail: `Parameters in BOTH query string AND POST body: ${queryBodyOverlap.join(', ')}\nFrameworks may prioritize query or body values differently — this enables parameter precedence attacks`,
      confidence: 'High',
    });
  }

  if (findings.length === 0) return;

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-hpp:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test by adding/modifying duplicate parameters to observe server-side behavior differences\nSkill: ~/.claude/skills/http-parameter-pollution/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
