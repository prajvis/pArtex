/**
 * OpenHunt Detection: Error & Debug Information Leak
 * ID: hunt-error-debug-leak
 * Category: Information Disclosure
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/directory-traversal/
 * Community overlap: none
 * Note: SQL error detection removed — covered by hunt-sql-error-detector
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

  const host = request.getHost();
  const path = request.getPath();
  const contentType = (lowerHeaders(response.getHeaders())['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip binary content types
  if (/^(image|audio|video|font)\//.test(contentType)) return;

  const findings = [];

  // --- Detection 1: framework-debug ---
  const frameworkPatterns = [
    { re: /Using the URLconf defined in/i, name: 'Django debug page' },
    { re: /ActionController::RoutingError/i, name: 'Rails routing error' },
    { re: /ActiveRecord::/i, name: 'Rails ActiveRecord error' },
    { re: /Werkzeug Debugger/i, name: 'Werkzeug debugger' },
    { re: /Whoops.*error/i, name: 'Laravel Whoops error page' },
    { re: /Whitelabel Error Page/i, name: 'Spring Whitelabel error page' },
  ];
  for (const { re, name } of frameworkPatterns) {
    const match = re.exec(respBody);
    if (match) {
      const evidence = respBody.substring(match.index, match.index + 200);
      findings.push({
        slug: 'framework-debug',
        title: 'DETECT: Framework Debug Page Exposed',
        detail: `Framework: ${name}\nEvidence: ${evidence}`,
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection 2: env-dump ---
  const envTokens = [
    'DATABASE_URL=', 'SECRET_KEY=', 'API_KEY=', 'AWS_ACCESS_KEY_ID=',
    'REDIS_URL=', 'SMTP_', 'DB_PASSWORD=', 'APP_SECRET=',
  ];
  const envHits = envTokens.filter(t => respBody.includes(t));
  if (envHits.length >= 3) {
    findings.push({
      slug: 'env-dump',
      title: 'DETECT: Environment Variable Dump in Response',
      detail: `Found ${envHits.length} env tokens: ${envHits.join(', ')}\nResponse contains a likely .env or config dump`,
      confidence: 'High',
    });
  }

  // --- Detection 3: internal-path ---
  const pathPatterns = [
    /\/var\/www\/\w+/,
    /\/home\/\w+\//,
    /C:\\(Users|inetpub)\\/i,
  ];
  for (const re of pathPatterns) {
    const match = re.exec(respBody);
    if (match) {
      // Check for nearby line numbers (within 50 chars)
      const vicinity = respBody.substring(Math.max(0, match.index - 50), match.index + match[0].length + 50);
      if (/line\s+\d+|:\d+:\d+|on line|\.php:\d+|\.py:\d+|\.js:\d+|\.java:\d+|\.rb:\d+/i.test(vicinity)) {
        const evidence = vicinity.substring(0, 200);
        findings.push({
          slug: 'internal-path',
          title: 'DETECT: Internal File Path Leaked in Error',
          detail: `Path pattern: ${re.source}\nEvidence: ${evidence}`,
          confidence: 'Medium',
        });
        break;
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-error-debug-leak:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Exploit exposed debug pages for RCE, extract credentials from env dumps, or map internal paths for LFI/path traversal.`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
