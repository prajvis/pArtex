/**
 * OpenHunt Detection: HTTP Method Discovery
 * ID: hunt-http-method-discovery
 * Category: SSRF & Request Manipulation
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/http-parameter-pollution/
 * Community overlap: complements hunt-verb-tampering-surface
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

  const host = request.getHost();
  const path = request.getPath();

  const allowHeader = respHeaders['allow']?.[0] ?? '';
  if (!allowHeader) return;

  const methods = allowHeader.split(',').map(m => m.trim().toUpperCase()).filter(Boolean);
  if (methods.length === 0) return;

  const findings = [];

  const dangerousMethods = ['PUT', 'DELETE', 'PATCH', 'TRACE', 'CONNECT'];
  const foundDangerous = methods.filter(m => dangerousMethods.includes(m));

  // Detection 1: TRACE method (XST attack surface)
  if (methods.includes('TRACE')) {
    findings.push({
      title: 'DETECT: TRACE Method Allowed (XST Surface)',
      detail: `Allow: ${allowHeader}\nTRACE method is enabled — this enables Cross-Site Tracing (XST) attacks.\nTRACE reflects the full request including cookies and authorization headers, which can be captured via XSS to steal HttpOnly cookies.`,
      confidence: 'High',
    });
  }

  // Detection 2: Dangerous state-changing methods
  const stateChanging = foundDangerous.filter(m => m !== 'TRACE' && m !== 'CONNECT');
  if (stateChanging.length > 0) {
    findings.push({
      title: 'DETECT: Dangerous HTTP Methods Available',
      detail: `Allow: ${allowHeader}\nDangerous methods: ${stateChanging.join(', ')}\nState-changing methods are available on this endpoint. Test each for unauthorized access — PUT for arbitrary writes, DELETE for resource removal, PATCH for partial modification.`,
      confidence: 'Medium',
    });
  }

  // Detection 3: Full method inventory (always report when Allow header is present)
  if (foundDangerous.length === 0 && methods.length > 0) {
    findings.push({
      title: 'DETECT: HTTP Methods Enumerated via Allow Header',
      detail: `Allow: ${allowHeader}\nMethods available: ${methods.join(', ')}\nThe Allow header reveals the complete method inventory for this endpoint.`,
      confidence: 'Low',
    });
  }

  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-method-discovery:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Send requests with each discovered method (especially PUT, DELETE, PATCH) to test for unauthorized operations. For TRACE, send a request with sensitive headers to confirm reflection.\nSkill: ~/.claude/skills/http-parameter-pollution/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
