/**
 * OpenHunt Detection: WebSocket Attack Surface
 * ID: hunt-websocket-attack-surface
 * Category: Cloud & Infrastructure
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/websocket-exploitation/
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
  const code = response.getCode();
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());

  const findings = [];

  // --- Detection 1: WebSocket upgrade response (101 Switching Protocols) ---
  const upgradeReq = (reqHeaders['upgrade']?.[0] ?? '').toLowerCase();
  const connectionReq = (reqHeaders['connection']?.[0] ?? '').toLowerCase();
  const isWSUpgrade = upgradeReq === 'websocket' && connectionReq.includes('upgrade');

  if (code === 101 || isWSUpgrade) {
    const wsAccept = respHeaders['sec-websocket-accept']?.[0];
    const wsProtocol = respHeaders['sec-websocket-protocol']?.[0] ?? 'none';
    const wsExtensions = respHeaders['sec-websocket-extensions']?.[0] ?? 'none';
    const acao = respHeaders['access-control-allow-origin']?.[0] ?? '';

    // Check for authentication on the upgrade request
    const hasAuth = !!(
      reqHeaders['authorization']?.[0] ||
      reqHeaders['cookie']?.[0]?.match(/session|auth|token|sid|jwt|csrf|xsrf/i)
    );

    // Check for Origin header (CSWSH protection)
    const originHeader = reqHeaders['origin']?.[0];
    const hasOrigin = !!originHeader;

    // Enumerate session/auth cookies sent with the upgrade
    const cookieHeader = reqHeaders['cookie']?.[0] ?? '';
    const sessionCookies = [];
    if (cookieHeader) {
      const cookiePairs = cookieHeader.split(/;\s*/);
      for (const pair of cookiePairs) {
        const name = pair.split('=')[0]?.trim().toLowerCase() ?? '';
        if (name.match(/session|auth|token|sid|jwt|csrf|xsrf/i)) {
          sessionCookies.push(pair.split('=')[0]?.trim());
        }
      }
    }

    // Check Set-Cookie in response for SameSite attributes
    const setCookies = respHeaders['set-cookie'] ?? [];
    const cookiesWithoutSameSite = [];
    for (const sc of setCookies) {
      const cookieName = sc.split('=')[0]?.trim() ?? '';
      if (!sc.toLowerCase().includes('samesite')) {
        cookiesWithoutSameSite.push(cookieName);
      }
    }

    const issues = [];
    if (!hasAuth) {
      issues.push('No authentication headers on WebSocket upgrade — endpoint may accept unauthenticated connections');
    }

    // If the server accepted without checking Origin, it's a CSWSH vector
    if (!hasOrigin) {
      issues.push('No Origin header on upgrade request — cannot determine if server validates origin');
    }

    // ACAO checks for origin validation weakness
    if (acao === '*') {
      issues.push('Access-Control-Allow-Origin: * — no origin restriction on WebSocket upgrade');
    } else if (!acao && code === 101) {
      issues.push('No Access-Control-Allow-Origin header on 101 response — origin validation may be absent');
    }

    if (wsExtensions.includes('permessage-deflate')) {
      issues.push('permessage-deflate enabled — potential for compression side-channel attacks');
    }

    if (sessionCookies.length > 0) {
      issues.push(`Auth cookies sent with upgrade: ${sessionCookies.join(', ')} — if SameSite is not set, CSWSH may be possible`);
    }

    if (cookiesWithoutSameSite.length > 0) {
      issues.push(`Set-Cookie without SameSite attribute: ${cookiesWithoutSameSite.join(', ')}`);
    }

    findings.push({
      title: 'DETECT: WebSocket Endpoint',
      detail: `WebSocket upgrade: ${code === 101 ? 'Successful (101)' : `Attempted (${code})`}\nProtocol: ${wsProtocol}\nExtensions: ${wsExtensions}\nAuth present: ${hasAuth ? 'Yes' : 'No'}\nOrigin: ${originHeader ?? 'absent'}\nACAO: ${acao || 'absent'}\n${issues.length > 0 ? 'Issues:\n' + issues.map(i => '- ' + i).join('\n') : 'No immediate issues detected'}`,
      confidence: issues.length > 0 ? 'Medium' : 'Low',
    });
  }

  // --- Detection 2: WebSocket URLs in JavaScript responses ---
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const isJS = contentType.includes('javascript') || contentType.includes('ecmascript');
  if (isJS) {
    const respBody = response.getBody()?.toText() ?? '';
    if ((response.getBody()?.length ?? 0) > 500000) return;

    // Look for WebSocket connection URLs in JS
    const wsUrlMatch = respBody.match(/new\s+WebSocket\s*\(\s*["'`](wss?:\/\/[^"'`]+)["'`]/i)
      || respBody.match(/["'`](wss?:\/\/[^"'`\s]{5,})["'`]/i);

    if (wsUrlMatch) {
      findings.push({
        title: 'DETECT: WebSocket URL in JavaScript',
        detail: `WebSocket URL: ${wsUrlMatch[1].substring(0, 200)}\nFound in JS bundle at ${path}\nTest the WebSocket endpoint for: CSWSH, injection, authentication bypass`,
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-websocket:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test CSWSH by connecting from a cross-origin page. Test for injection in WebSocket messages. Check if authentication can be bypassed on upgrade.\nSkill: ~/.claude/skills/websocket-exploitation/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
