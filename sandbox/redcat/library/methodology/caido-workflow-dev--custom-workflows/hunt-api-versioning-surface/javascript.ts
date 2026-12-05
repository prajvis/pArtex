/**
 * OpenHunt Detection: API Versioning Surface
 * ID: hunt-api-versioning-surface
 * Category: Information Disclosure
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/api-key-leaks/
 * Community overlap: none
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
  const binaryTypes = ['image/', 'font/', 'audio/', 'video/', 'application/octet-stream', 'application/zip', 'application/pdf'];
  if (binaryTypes.some(t => contentType.includes(t))) return;

  const host = request.getHost();
  const path = request.getPath();
  const code = response.getCode();
  const respBody = response.getBody()?.toText() ?? '';

  const findings = [];

  // Detection 1: Extract version from URL path
  const versionMatch = path.match(/\/(v(\d+))(\/|$)/i);
  if (versionMatch) {
    const versionSegment = versionMatch[1];
    const versionNum = parseInt(versionMatch[2], 10);
    const versionedBasePath = path.replace(/\/v\d+(\/.*)?$/i, '');

    // Flag old API versions (v1, v2 are commonly outdated)
    if (versionNum <= 2 && code >= 200 && code < 400) {
      findings.push({
        title: `DETECT: Old API Version Active (${versionSegment})`,
        detail: `API version ${versionSegment} is responding with ${code}.\nOlder API versions often have weaker security controls, missing rate limits, or deprecated authentication.\nPath: ${path}`,
        confidence: 'Medium',
      });
    }
  }

  // Detection 2: API version headers
  const apiVersionHeader = respHeaders['x-api-version']?.[0] ?? respHeaders['api-version']?.[0] ?? '';
  if (apiVersionHeader) {
    findings.push({
      title: 'DETECT: API Version Header Disclosed',
      detail: `API version disclosed via response header: ${apiVersionHeader}\nThis reveals the exact API version in use, useful for targeted attacks against known version-specific vulnerabilities.`,
      confidence: 'Low',
    });
  }

  // Detection 3: Deprecated API indicators
  const deprecatedPatterns = [
    { pattern: /"deprecated"\s*:\s*true/i, label: '"deprecated": true in response body' },
    { pattern: /"sunset"\s*:/i, label: '"sunset" field in response body' },
  ];
  const deprecatedHeader = respHeaders['x-api-deprecated']?.[0] ?? respHeaders['sunset']?.[0] ?? '';

  for (const dp of deprecatedPatterns) {
    if (dp.pattern.test(respBody)) {
      findings.push({
        title: 'DETECT: Deprecated API Endpoint',
        detail: `Deprecated API indicator found: ${dp.label}\nDeprecated endpoints may lack security patches and monitoring.`,
        confidence: 'Medium',
      });
      break;
    }
  }

  if (deprecatedHeader) {
    findings.push({
      title: 'DETECT: Deprecated API Header',
      detail: `Deprecation header present: ${deprecatedHeader}\nThe API signals this endpoint is deprecated — it may receive less security attention.`,
      confidence: 'Medium',
    });
  }

  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-api-versioning:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Enumerate other API versions (v1, v2, v3...) and compare security controls, authentication requirements, and available endpoints\nSkill: ~/.claude/skills/api-key-leaks/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
