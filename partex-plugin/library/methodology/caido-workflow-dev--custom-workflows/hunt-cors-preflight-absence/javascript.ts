/**
 * OpenHunt Detection: CORS Preflight Absence
 * ID: hunt-cors-preflight-absence
 * Category: SSRF & Request Manipulation
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/cors-misconfiguration/
 * Community overlap: none (complements hunt-cors-misconfiguration)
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
  const reqHeaders = lowerHeaders(request.getHeaders());

  const host = request.getHost();
  const path = request.getPath();

  const acam = (respHeaders['access-control-allow-methods']?.[0] ?? '').toUpperCase();
  if (!acam) return;

  const acao = respHeaders['access-control-allow-origin']?.[0] ?? '';
  const acah = (respHeaders['access-control-allow-headers']?.[0] ?? '').toLowerCase();
  const acac = (respHeaders['access-control-allow-credentials']?.[0] ?? '').toLowerCase();
  const requestOrigin = reqHeaders['origin']?.[0] ?? '';

  const findings = [];

  // Parse allowed methods
  const methods = acam.split(',').map(m => m.trim()).filter(Boolean);
  const dangerousMethods = ['PUT', 'DELETE', 'PATCH', 'TRACE', 'CONNECT'];
  const foundDangerous = methods.filter(m => dangerousMethods.includes(m));

  // Detection 1: Dangerous methods with wildcard or reflected origin
  const isPermissiveOrigin = acao === '*' || (requestOrigin && acao === requestOrigin);
  if (foundDangerous.length > 0 && isPermissiveOrigin) {
    let detail = `Access-Control-Allow-Methods: ${acam}\nAccess-Control-Allow-Origin: ${acao}\nDangerous methods allowed: ${foundDangerous.join(', ')}`;

    if (acac === 'true') {
      detail += '\nAccess-Control-Allow-Credentials: true — credentials will be included in cross-origin requests';
    }

    findings.push({
      title: 'DETECT: CORS Dangerous Methods with Permissive Origin',
      detail,
      confidence: 'High',
    });
  }

  // Detection 2: Sensitive headers allowed cross-origin
  const sensitiveHeaders = ['authorization', 'x-api-key', 'x-csrf-token', 'x-auth-token'];
  const foundSensitive = sensitiveHeaders.filter(h => acah.includes(h));
  if (foundSensitive.length > 0 && isPermissiveOrigin) {
    findings.push({
      title: 'DETECT: CORS Allows Sensitive Headers Cross-Origin',
      detail: `Access-Control-Allow-Headers includes: ${foundSensitive.join(', ')}\nAccess-Control-Allow-Origin: ${acao}\nSensitive authentication headers are allowed in cross-origin requests, enabling credential relay from attacker-controlled pages.`,
      confidence: 'High',
    });
  }

  // Detection 3: Credentials with dangerous methods (highest risk)
  if (acac === 'true' && foundDangerous.length > 0) {
    const originDetail = acao === '*' ? 'wildcard (*)' : acao ? `reflected (${acao})` : 'not set';
    findings.push({
      title: 'DETECT: CORS Credentialed Dangerous Methods',
      detail: `Access-Control-Allow-Credentials: true\nAccess-Control-Allow-Methods: ${acam}\nOrigin policy: ${originDetail}\nCredentialed cross-origin requests with state-changing methods — full CSRF via CORS.`,
      confidence: 'High',
    });
  }

  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-cors-preflight:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Send a preflight OPTIONS request and verify the server enforces proper preflight checks. Test cross-origin PUT/DELETE/PATCH requests from an attacker-controlled page.\nSkill: ~/.claude/skills/cors-misconfiguration/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
