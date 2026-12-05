/**
 * OpenHunt Detection: Timing Attack Surface
 * ID: hunt-timing-attack-surface
 * Category: Miscellaneous High-Value
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/race-condition/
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

  const host = request.getHost();
  const path = request.getPath();
  const method = request.getMethod();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const roundtrip = response.getRoundtripTime();
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip static assets
  if (/\.(css|js|png|jpg|jpeg|gif|ico|svg|woff2?|ttf|eot|map)$/i.test(path)) return;

  const findings = [];

  // --- Detection 1: Auth endpoints with timing-observable responses ---
  // Login/auth endpoints where response timing may differ between valid and invalid users
  if (method === 'POST' && /\/(login|signin|auth|authenticate|api\/auth|api\/login|session)\b/i.test(path)) {
    if (code === 200 || code === 401 || code === 403 || code === 422) {
      findings.push({
        title: 'DETECT: Auth Endpoint — Timing Oracle Candidate',
        detail: `Auth endpoint: ${method} ${path}\nStatus: ${code}\nRoundtrip: ${roundtrip}ms\nAuth endpoints often have measurable timing differences between valid/invalid usernames due to: password hashing (bcrypt/scrypt only runs for existing users), database lookups, LDAP queries\nTest: send requests with known-valid vs random usernames and compare response times`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 3: DNS rebinding indicators ---
  // Short TTL DNS references or responses indicating DNS-sensitive behavior
  const accessControlOrigin = respHeaders['access-control-allow-origin']?.[0] ?? '';

  // Check for DNS-related content in responses that suggest rebindable services
  if (respBody.includes('127.0.0.1') || respBody.includes('localhost')) {
    // Service references to localhost in responses — potential DNS rebinding target
    const localhostRefs = respBody.match(/(https?:\/\/)?(127\.0\.0\.1|localhost)(:\d+)?/gi);
    if (localhostRefs && localhostRefs.length > 0) {
      const isAPI = contentType.includes('json') || contentType.includes('javascript');
      if (isAPI) {
        findings.push({
          title: 'DETECT: Localhost Reference in API Response',
          detail: `Localhost URLs in response: ${localhostRefs.slice(0, 3).join(', ')}\nServices referencing localhost may be vulnerable to DNS rebinding if they trust Host header for origin validation\nDNS rebinding can bypass same-origin policy to access internal services`,
          confidence: 'Low',
        });
      }
    }
  }

  // --- Detection 4: Short cache/TTL headers suggesting ephemeral content ---
  const cacheControl = (respHeaders['cache-control']?.[0] ?? '').toLowerCase();
  const maxAgeMatch = cacheControl.match(/max-age\s*=\s*(\d+)/);
  if (maxAgeMatch) {
    const maxAge = parseInt(maxAgeMatch[1], 10);
    // Very short max-age on API responses with CORS — may be exploitable via timing
    if (maxAge <= 5 && accessControlOrigin && accessControlOrigin !== '*') {
      findings.push({
        title: 'DETECT: Very Short Cache TTL with CORS',
        detail: `Cache-Control: max-age=${maxAge} with ACAO: ${accessControlOrigin}\nVery short cache TTL combined with CORS may indicate race-condition-sensitive endpoints\nThe short TTL suggests the content changes rapidly — useful for timing-based attacks`,
        confidence: 'Low',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-timing:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nRoundtrip: ${roundtrip}ms\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Measure response time variance with controlled inputs. Test auth timing with valid vs invalid usernames to confirm user enumeration.\nSkill: ~/.claude/skills/race-condition/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
