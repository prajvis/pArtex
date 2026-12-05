/**
 * OpenHunt Detection: Hidden Parameter Surface
 * ID: hunt-hidden-parameter-surface
 * Category: Request Manipulation
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/hidden-parameters/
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
  const method = request.getMethod();
  const code = response.getCode();
  const query = request.getQuery();
  const respBody = response.getBody()?.toText() ?? '';
  const respBodyLower = respBody.toLowerCase();

  const findings = [];

  // --- Detection 1: Unknown parameter error responses ---
  const paramErrorPatterns = [
    'unknown parameter', 'invalid parameter', 'unexpected parameter',
    'unexpected field', 'unrecognized field', 'parameter is not allowed',
    'unknown field', 'invalid field', 'not a valid parameter',
    'unrecognized parameter', 'not a recognized parameter',
  ];
  const paramErrorHit = paramErrorPatterns.find(p => respBodyLower.includes(p));

  if (paramErrorHit) {
    findings.push({
      title: 'DETECT: Unknown Parameter Error Response',
      detail: `Response contains parameter validation message: "${paramErrorHit}"\nThe application explicitly validates parameter names — this confirms a whitelist exists\nFuzz with common parameter names (debug, admin, verbose, internal, role, id) to discover hidden/undocumented parameters`,
      confidence: 'High',
    });
  }

  // --- Detection 2: Debug/admin parameter indicators ---
  const debugParams = ['debug', 'admin', 'test', 'verbose', 'internal', 'dev', 'staging'];
  const queryLower = query.toLowerCase();
  const activeDebugParams = debugParams.filter(p => {
    const re = new RegExp(`[?&]${p}=`, 'i');
    return re.test(query) || re.test(`?${query}`);
  });

  if (activeDebugParams.length > 0) {
    findings.push({
      title: 'DETECT: Debug/Admin Parameter in Request',
      detail: `Query string contains debug/admin parameters: ${activeDebugParams.join(', ')}\nQuery: ${query.substring(0, 200)}\nThese parameters may enable verbose error output, bypass authentication, expose internal data, or change application behavior\nTest with different values (true, 1, yes) and observe response changes`,
      confidence: 'Medium',
    });
  }

  // --- Detection 3: 405 Method Not Allowed on non-standard methods ---
  if (code === 405) {
    const standardMethods = ['GET', 'POST', 'HEAD', 'OPTIONS'];
    if (!standardMethods.includes(method.toUpperCase())) {
      const allowHeader = lowerHeaders(response.getHeaders())['allow']?.[0] ?? '';
      findings.push({
        title: 'DETECT: 405 Method Not Allowed — Method Dispatcher Active',
        detail: `${method} ${path} returned 405 Method Not Allowed\n${allowHeader ? `Allow header: ${allowHeader}` : 'No Allow header returned'}\nThe server has an active method dispatcher that rejects unsupported methods\nTest with: PUT, DELETE, PATCH, TRACE, CONNECT, and method override headers\nMethod tampering can bypass access controls on state-changing operations`,
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-hidden-param:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Fuzz for hidden parameters using wordlists and probe method dispatcher with non-standard HTTP methods\nSkill: ~/.claude/skills/hidden-parameters/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
