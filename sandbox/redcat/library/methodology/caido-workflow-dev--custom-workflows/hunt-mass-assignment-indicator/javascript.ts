/**
 * OpenHunt Detection: Mass Assignment Indicator
 * ID: hunt-mass-assignment-indicator
 * Category: Access Control
 * Colour: #f59e0b
 * Dedup: per-host-method-path
 * Skill refs: ~/.claude/skills/mass-assignment/
 * Community overlap: gap-sus-params (complements — this specifically targets privilege-escalation fields in write request bodies and identifies unmapped response fields as injection candidates)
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

  const method = request.getMethod();

  // Only POST/PUT/PATCH
  if (!['POST', 'PUT', 'PATCH'].includes(method)) return;

  const host = request.getHost();
  const path = request.getPath();
  const code = response.getCode();
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());
  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip binary content types on request
  const binaryTypes = ['image/', 'font/', 'audio/', 'video/', 'application/octet-stream', 'application/zip', 'multipart/form-data'];
  if (binaryTypes.some(t => reqContentType.includes(t))) return;

  const reqBody = request.getBody()?.toText() ?? '';
  if (!reqBody) return;

  const privilegeFields = [
    'role', 'admin', 'is_admin', 'isAdmin', 'is_superuser', 'isSuperuser',
    'permissions', 'group', 'scope', 'privilege', 'access_level', 'accessLevel',
    'verified', 'is_verified', 'isVerified', 'active', 'confirmed',
    'balance', 'credits', 'plan', 'tier', 'status',
    'owner_id', 'ownerId', 'organization_id', 'organizationId',
    'tenant_id', 'tenantId', 'is_premium', 'isPremium', 'subscription'
  ];

  // --- Parse request body fields ---
  const requestFields = new Set();

  if (reqContentType.includes('json')) {
    // Parse JSON: top-level + 1 nesting level
    try {
      const json = JSON.parse(reqBody);
      if (json && typeof json === 'object' && !Array.isArray(json)) {
        for (const key of Object.keys(json)) {
          requestFields.add(key);
          if (json[key] && typeof json[key] === 'object' && !Array.isArray(json[key])) {
            for (const nestedKey of Object.keys(json[key])) {
              requestFields.add(nestedKey);
            }
          }
        }
      }
    } catch {
      // Malformed JSON — skip
    }
  } else if (reqContentType.includes('x-www-form-urlencoded')) {
    // Parse form-encoded + Rails bracket notation user[role]
    const params = new URLSearchParams(reqBody);
    for (const [key] of params) {
      requestFields.add(key);
      // Rails bracket notation: user[role] -> extract "role"
      const bracketMatch = key.match(/\[([^\]]+)\]/g);
      if (bracketMatch) {
        for (const m of bracketMatch) {
          requestFields.add(m.slice(1, -1));
        }
      }
    }
  } else {
    // Unsupported content type
    return;
  }

  if (requestFields.size === 0) return;

  const findings = [];

  // --- Detection 1: Privilege fields in request body (Request Surface) ---
  const reqPrivilegeFields = privilegeFields.filter(f => requestFields.has(f));

  if (reqPrivilegeFields.length > 0) {
    findings.push({
      title: `DETECT: Mass Assignment Request Surface (${reqPrivilegeFields.join(', ')})`,
      detail: `Method: ${method}\nPath: ${path}\nPrivilege fields in request body: ${reqPrivilegeFields.join(', ')}\nThe application accepts these fields in a write request — test if the server processes them to escalate privileges, change ownership, or modify billing/plan`,
      confidence: 'High',
    });
  }

  // --- Detection 2: Privilege fields in response NOT in request (Response Surface) ---
  if (respContentType.includes('json')) {
    const respBody = response.getBody()?.toText() ?? '';
    if (respBody.length > 0) {
      try {
        const respJson = JSON.parse(respBody);
        if (respJson && typeof respJson === 'object') {
          const responseFields = new Set();

          const extractKeys = (obj, depth) => {
            if (!obj || typeof obj !== 'object' || depth > 1) return;
            const keys = Array.isArray(obj) ? [] : Object.keys(obj);
            for (const key of keys) {
              responseFields.add(key);
              if (typeof obj[key] === 'object') {
                extractKeys(obj[key], depth + 1);
              }
            }
            if (Array.isArray(obj) && obj.length > 0 && typeof obj[0] === 'object') {
              extractKeys(obj[0], depth + 1);
            }
          };

          extractKeys(respJson, 0);

          // Fields in response that are privilege-related but NOT in the request
          const injectionCandidates = privilegeFields.filter(
            f => responseFields.has(f) && !requestFields.has(f)
          );

          if (injectionCandidates.length > 0) {
            findings.push({
              title: `DETECT: Mass Assignment Response Surface (${injectionCandidates.join(', ')})`,
              detail: `Method: ${method}\nPath: ${path}\nPrivilege fields in response but NOT in request: ${injectionCandidates.join(', ')}\nThese fields exist on the server-side model but were not sent by the client — add them to the request body to test if the server binds them (mass assignment injection)`,
              confidence: 'High',
            });
          }
        }
      } catch {
        // Malformed JSON response — skip
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-mass-assignment-indicator:${host}:${method}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nMethod: ${method}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: For request surface — modify the privilege field values and observe if the server applies them. For response surface — add the missing fields to the request body with escalated values and check if the response reflects the change.\nSkill: ~/.claude/skills/mass-assignment/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
