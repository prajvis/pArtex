/**
 * OpenHunt Detection: Prototype Pollution Gadget Scanner
 * ID: hunt-prototype-pollution
 * Category: XSS & Client-Side
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/prototype-pollution/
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

  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only scan JavaScript responses
  if (!contentType.includes('javascript') && !contentType.includes('ecmascript')) return;

  const host = request.getHost();
  const path = request.getPath();
  const respBody = response.getBody()?.toText() ?? '';

  if (!respBody) return;

  const indicators = [];

  // --- Detection 1: Dangerous merge/extend patterns ---
  const mergePatterns = [
    { re: /\b_\.merge\s*\(/g, label: '_.merge() — Lodash deep merge' },
    { re: /\b_\.mergeWith\s*\(/g, label: '_.mergeWith() — Lodash custom merge' },
    { re: /\b_\.defaultsDeep\s*\(/g, label: '_.defaultsDeep() — Lodash deep defaults' },
    { re: /\b_\.setWith\s*\(/g, label: '_.setWith() — Lodash path assignment' },
    { re: /\b_\.set\s*\(/g, label: '_.set() — Lodash path assignment' },
    { re: /\$\.extend\s*\(\s*true\s*,/g, label: '$.extend(true, ...) — jQuery deep extend' },
    { re: /jQuery\.extend\s*\(\s*true\s*,/g, label: 'jQuery.extend(true, ...) — jQuery deep extend' },
    { re: /Object\.assign\s*\(/g, label: 'Object.assign() — shallow merge (gadget entry point)' },
  ];

  for (const { re, label } of mergePatterns) {
    if (re.test(respBody)) {
      indicators.push(label);
    }
  }

  // --- Detection 2: Custom recursive merge patterns ---
  const recursiveMergeRe = /function\s+\w*[Mm]erge\w*\s*\([^)]*\)\s*\{[^}]{0,500}(for\s*\(\s*(var|let|const)\s+\w+\s+in\b|Object\.keys\s*\()/;
  if (recursiveMergeRe.test(respBody)) {
    indicators.push('Custom recursive merge function detected');
  }

  // --- Detection 3: __proto__ references ---
  if (/__proto__/.test(respBody)) {
    // Exclude simple hasOwnProperty guards
    const protoContextRe = /__proto__/g;
    let match;
    while ((match = protoContextRe.exec(respBody)) !== null) {
      const start = Math.max(0, match.index - 150);
      const end = Math.min(respBody.length, match.index + 150);
      const ctx = respBody.substring(start, end);

      // Skip if this is a guard/filter (hasOwnProperty check excluding __proto__)
      if (/["']__proto__["']\s*[!=]==?\s*\w|hasOwnProperty\s*\(\s*["']__proto__/.test(ctx)) continue;

      indicators.push('__proto__ reference found in code');
      break;
    }
  }

  // --- Detection 4: constructor.prototype references ---
  if (/constructor\s*\.\s*prototype/.test(respBody)) {
    indicators.push('constructor.prototype reference found');
  }

  // --- Detection 5: Vulnerable library version strings ---
  const vulnLibs = [
    { re: /[Ll]odash\s+v?(\d+\.\d+\.\d+)/, name: 'Lodash', maxSafe: '4.17.21' },
    { re: /[jJ](?:query|Query)\s+v?(\d+\.\d+\.\d+)/, name: 'jQuery', maxSafe: '3.4.0' },
    { re: /[Hh]andlebars\s+v?(\d+\.\d+\.\d+)/, name: 'Handlebars', maxSafe: '4.7.7' },
    { re: /["']merge["']\s*:\s*["'](\d+\.\d+\.\d+)["']/, name: 'Merge', maxSafe: '2.1.0' },
  ];

  for (const { re, name, maxSafe } of vulnLibs) {
    const vMatch = re.exec(respBody);
    if (vMatch) {
      const version = vMatch[1];
      if (compareVersions(version, maxSafe) < 0) {
        indicators.push(`${name} ${version} — vulnerable to prototype pollution (safe >= ${maxSafe})`);
      }
    }
  }

  if (indicators.length === 0) return;

  // --- Create finding ---
  const dedupeKey = `detect:hunt-prototype-pollution:${host}:${path}`;

  await sdk.findings.create({
    title: 'DETECT: Prototype Pollution Gadgets',
    description: `Host: ${host}\nPath: ${path}\nIndicators found: ${indicators.length}\n\n${indicators.map(i => '- ' + i).join('\n')}\n\nNext step: Test with __proto__[polluted]=true or constructor[prototype][polluted]=true via query params, JSON body, or hash fragments. Check if polluted properties appear on Object.prototype.\nSkill: ~/.claude/skills/prototype-pollution/`,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}

/**
 * Compare two semver strings. Returns -1 if a < b, 0 if equal, 1 if a > b.
 */
function compareVersions(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] || 0) < (pb[i] || 0)) return -1;
    if ((pa[i] || 0) > (pb[i] || 0)) return 1;
  }
  return 0;
}
