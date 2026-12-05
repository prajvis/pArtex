/**
 * OpenHunt Detection: Server-Side Parameter Pollution Surface
 * ID: hunt-sspp-surface
 * Category: Request Manipulation (Derived)
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/server-side-parameter-pollution/
 * Community overlap: hpp-surface (HPP detects duplicate param names in single request; SSPP is server-to-internal-API forwarding — distinct attack class)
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
  const responseCode = response.getCode();
  const responseBody = response.getBody()?.toText() ?? '';
  const query = request.getQuery() ?? '';

  const findings = [];

  // --- A) Internal parameter disclosure in error responses ---
  if (responseCode === 400 || responseCode === 422) {
    // Patterns that reveal internal API parameter names
    const internalParamPatterns = [
      /unknown\s+param(?:eter)?[:\s]+["']?(\w+)["']?/i,
      /invalid\s+(?:value\s+for|param(?:eter)?)[:\s]+["']?(\w+)["']?/i,
      /unexpected\s+param(?:eter)?[:\s]+["']?(\w+)["']?/i,
      /(?:required\s+field|missing\s+required\s+param(?:eter)?)[:\s]+["']?(\w+)["']?/i,
      /"(?:unknown|invalid|unexpected)\s+param(?:eter)?"\s*:\s*"(\w+)"/i,
    ];

    // Collect submitted parameter names from the request
    const submittedParams = new Set();
    if (query) {
      for (const pair of query.split('&')) {
        const eqIdx = pair.indexOf('=');
        const name = eqIdx >= 0 ? pair.substring(0, eqIdx) : pair;
        if (name) submittedParams.add(name.toLowerCase());
      }
    }
    const reqContentType = (lowerHeaders(request.getHeaders())['content-type']?.[0] ?? '').toLowerCase();
    if (reqContentType.includes('application/x-www-form-urlencoded')) {
      const bodyText = request.getBody()?.toText() ?? '';
      for (const pair of bodyText.split('&')) {
        const eqIdx = pair.indexOf('=');
        const name = eqIdx >= 0 ? pair.substring(0, eqIdx) : pair;
        if (name) submittedParams.add(name.toLowerCase());
      }
    }

    // Check for generic internal API contract disclosure patterns (no specific param name needed)
    const genericPatterns = [
      /missing\s+required\s+param(?:eter)?/i,
      /required\s+field\s+missing/i,
      /invalid\s+parameter/i,
      /unexpected\s+parameter/i,
    ];

    let leakedParams = [];
    for (const pattern of internalParamPatterns) {
      const match = responseBody.match(pattern);
      if (match && match[1] && !submittedParams.has(match[1].toLowerCase())) {
        leakedParams.push(match[1]);
      }
    }

    let genericLeak = false;
    for (const pattern of genericPatterns) {
      if (pattern.test(responseBody)) {
        genericLeak = true;
        break;
      }
    }

    if (leakedParams.length > 0) {
      findings.push({
        title: 'DETECT: SSPP Internal Parameter Disclosure',
        detail: `Error response (${responseCode}) reveals internal API parameter name(s) not present in the original request: ${leakedParams.join(', ')}\nThis suggests the server forwards requests to an internal API with a different parameter schema — a strong SSPP indicator`,
        confidence: 'High',
        slug: 'SSPPInternalParamDisclosure',
      });
    } else if (genericLeak) {
      findings.push({
        title: 'DETECT: SSPP Internal API Contract Leak',
        detail: `Error response (${responseCode}) contains language revealing internal API parameter requirements ("missing required parameter", "invalid parameter", "unexpected parameter")\nThis discloses the internal API contract and may indicate SSPP forwarding`,
        confidence: 'Medium',
        slug: 'SSPPInternalAPIContractLeak',
      });
    }
  }

  // --- B) Parameter echo anomalies (URL-encoded metacharacters reflected decoded) ---
  // Look for cases where encoded query metacharacters appear decoded in the response
  const encodedMetaPatterns = [
    { encoded: '%26', decoded: '&', label: 'ampersand' },
    { encoded: '%23', decoded: '#', label: 'hash' },
    { encoded: '%3d', decoded: '=', label: 'equals' },
    { encoded: '%3D', decoded: '=', label: 'equals' },
  ];

  if (query) {
    for (const meta of encodedMetaPatterns) {
      if (query.toLowerCase().includes(meta.encoded.toLowerCase())) {
        // Check if the response body contains a value that looks like an unescaped fragment
        // i.e. something like "peter#foo" when the query had "peter%23foo"
        const encodedIdx = query.toLowerCase().indexOf(meta.encoded.toLowerCase());
        // Get surrounding value context (up to 20 chars before the encoded sequence)
        const valueBefore = query.substring(Math.max(0, encodedIdx - 20), encodedIdx).replace(/.*[=&]/, '');
        if (valueBefore.length >= 2 && responseBody.includes(valueBefore + meta.decoded)) {
          findings.push({
            title: 'DETECT: SSPP Parameter Echo Anomaly',
            detail: `Request parameter value contained URL-encoded metacharacter (${meta.encoded} = ${meta.label}), and the response body reflects an unescaped fragment: "${valueBefore}${meta.decoded}..."\nThis suggests the backend forwarded the encoded value unescaped, confirming internal query string injection`,
            confidence: 'High',
            slug: 'SSPPParameterEchoAnomaly',
          });
          break;
        }
      }
    }
  }

  // --- C) SSPP probe patterns in request ---
  // Detect requests that appear to be probing for SSPP
  const ssppProbeIndicators = [];

  // URL-encoded query metacharacters in parameter values
  if (query) {
    if (/%26/i.test(query)) ssppProbeIndicators.push('URL-encoded & (%26) in query param value');
    if (/%23/i.test(query)) ssppProbeIndicators.push('URL-encoded # (%23) in query param value');
    if (/%3[dD]/.test(query)) ssppProbeIndicators.push('URL-encoded = (%3d) in query param value');
  }

  // Double-encoded metacharacters
  if (query) {
    if (/%2526/i.test(query)) ssppProbeIndicators.push('Double-encoded & (%2526) in query — SSPP probe');
    if (/%2523/i.test(query)) ssppProbeIndicators.push('Double-encoded # (%2523) in query — SSPP probe');
    if (/%253[dD]/.test(query)) ssppProbeIndicators.push('Double-encoded = (%253d) in query — SSPP probe');
  }

  // Path-based parameter pollution (encoded path traversal in param value)
  if (query && /(?:\.\.%2[fF]|%2[fF]\.\.)/i.test(query)) {
    ssppProbeIndicators.push('URL-encoded path traversal (../  or  /../) in query param — REST path pollution probe');
  }

  if (ssppProbeIndicators.length > 0) {
    findings.push({
      title: 'DETECT: SSPP Probe Patterns in Request',
      detail: `Request contains URL-encoded query metacharacters in parameter values, consistent with SSPP probing:\n- ${ssppProbeIndicators.join('\n- ')}\nIf the server forwards these to internal APIs without decoding/re-encoding, the backend query string can be manipulated`,
      confidence: 'Medium',
      slug: 'SSPPProbePatterns',
    });
  }

  if (findings.length === 0) return;

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-sspp:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test by injecting %26 and %23 into parameter values and observe whether the backend processes additional parameters or fragments\nSkill: ~/.claude/skills/server-side-parameter-pollution/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
