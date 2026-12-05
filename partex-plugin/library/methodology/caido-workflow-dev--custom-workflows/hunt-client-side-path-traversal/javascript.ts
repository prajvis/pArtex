/**
 * OpenHunt Detection: Client-Side Path Traversal
 * ID: hunt-client-side-path-traversal
 * Category: File Handling
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/client-side-path-traversal/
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
  const reqHeaders = lowerHeaders(request.getHeaders());

  const findings = [];

  // --- Detection 1: Traversal sequences in path ---
  const traversalPatterns = [
    { re: /\.\.\//, label: '../ (literal traversal)' },
    { re: /\.\.\\/, label: '..\\ (backslash traversal)' },
    { re: /%2e%2e%2f/i, label: '%2e%2e%2f (URL-encoded traversal)' },
    { re: /%2e%2e%5c/i, label: '%2e%2e%5c (URL-encoded backslash traversal)' },
    { re: /%252e%252e%252f/i, label: '%252e%252e%252f (double-encoded traversal)' },
    { re: /%c0%ae%c0%ae/i, label: '%c0%ae%c0%ae (overlong UTF-8 traversal)' },
    { re: /\.\.%2f/i, label: '..%2f (partial encoding)' },
    { re: /%2e\.\//i, label: '%2e./ (partial encoding)' },
  ];

  const matchedTraversals = [];
  for (const { re, label } of traversalPatterns) {
    if (re.test(path)) {
      matchedTraversals.push(label);
    }
  }

  if (matchedTraversals.length > 0) {
    findings.push({
      title: 'DETECT: Path Traversal Sequences in URL',
      detail: `Traversal sequences found in request path:\n${matchedTraversals.map(m => '- ' + m).join('\n')}\nPath: ${path}\nIf this request originates from client-side JavaScript, the traversal may redirect API calls to unintended endpoints`,
      confidence: 'High',
    });
  }

  // --- Detection 2: SPA API fetch with auth tokens (CSPT injection surface) ---
  const isApiPath = /\/api\//i.test(path);
  const hasXsrfToken = !!(reqHeaders['x-xsrf-token']?.[0]);
  const hasCsrfToken = !!(reqHeaders['x-csrf-token']?.[0]);
  const hasAuthHeader = !!(reqHeaders['authorization']?.[0]);
  const hasAuthTokens = hasXsrfToken || hasCsrfToken || hasAuthHeader;

  if (isApiPath && hasAuthTokens) {
    const tokenTypes = [];
    if (hasXsrfToken) tokenTypes.push('X-Xsrf-Token');
    if (hasCsrfToken) tokenTypes.push('X-Csrf-Token');
    if (hasAuthHeader) tokenTypes.push('Authorization');

    findings.push({
      title: 'DETECT: SPA Authenticated API Call',
      detail: `API path: ${path}\nAuth headers: ${tokenTypes.join(', ')}\nSPA making authenticated API calls — if the path includes user-controlled segments (from URL hash, query params, or postMessage), an attacker can divert these authenticated requests to different API endpoints via path traversal`,
      confidence: 'Low',
    });
  }

  // --- Detection 3: Dynamic path segments (CSPT injection points) ---
  // Match patterns like /api/v1/<uuid-or-id>/action or /api/users/<id>/profile
  const dynamicSegmentRe = /\/api\/(?:v\d+\/)?(?:[^/]+\/)*([0-9a-f]{8,}|[0-9]+)\/[^/]+/i;
  const dynamicMatch = path.match(dynamicSegmentRe);
  if (dynamicMatch && hasAuthTokens) {
    const idSegment = dynamicMatch[1];
    findings.push({
      title: 'DETECT: Dynamic API Path with Auth Token',
      detail: `API path: ${path}\nDynamic segment: ${idSegment}\nAuthenticated API call with user-controllable path segment\nIf the ID originates from client-side state (URL hash, query param, postMessage), replacing it with ../admin or ../other-endpoint may access unauthorized resources`,
      confidence: 'Medium',
    });
  }

  // --- Detection 4: Diverted fetch with auth (confirmed CSPT) ---
  const stateMutatingMethods = ['POST', 'PUT', 'PATCH', 'DELETE'];
  if (stateMutatingMethods.includes(method) && hasAuthTokens && matchedTraversals.length > 0) {
    findings.push({
      title: 'DETECT: Authenticated State-Changing Request with Traversal',
      detail: `Method: ${method}\nPath: ${path}\nTraversal sequences: ${matchedTraversals.map(m => m.split(' ')[0]).join(', ')}\nAuth tokens present — authenticated state-changing request sent to a traversed path\nThis is a strong indicator of exploitable client-side path traversal (CSPT)\nThe auth tokens are being sent to the traversed endpoint, enabling cross-endpoint attacks`,
      confidence: 'High',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-client-side-path-traversal:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Identify where path segments originate in client-side code, then inject traversal sequences via URL fragment, query parameters, or postMessage\nSkill: ~/.claude/skills/client-side-path-traversal/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
