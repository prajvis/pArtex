/**
 * OpenHunt Detection: CORS Misconfiguration Detector
 * ID: hunt-cors-misconfiguration
 * Category: SSRF & Request Manipulation
 * Colour: #f97316
 * Dedup: per-host
 * Skill refs: ~/.claude/skills/cross-site-request-forgery/
 * Community overlap: none (standalone CORS misconfiguration detector)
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
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());

  const acao = respHeaders['access-control-allow-origin']?.[0] ?? '';
  const acac = (respHeaders['access-control-allow-credentials']?.[0] ?? '').toLowerCase();
  const acam = (respHeaders['access-control-allow-methods']?.[0] ?? '').toLowerCase();
  const requestOrigin = reqHeaders['origin']?.[0] ?? '';
  const hasCredentials = acac === 'true';

  const findings = [];

  // --- Detection 1: Wildcard with credentials ---
  if (acao === '*' && hasCredentials) {
    findings.push({
      title: 'DETECT: CORS Wildcard with Credentials',
      detail: `Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\nThis combination is technically invalid per spec but some servers send it — browsers should reject it, but intermediary caches or non-browser clients may not`,
      confidence: 'High',
    });
  }

  // --- Detection 2: Origin reflection with credentials ---
  if (requestOrigin && acao === requestOrigin && hasCredentials) {
    // Check if origin is not same-site
    const originHost = (() => {
      try { return new URL(requestOrigin).hostname; } catch (_) { return ''; }
    })();
    if (originHost && originHost.toLowerCase() !== host.toLowerCase()) {
      findings.push({
        title: 'DETECT: CORS Origin Reflection with Credentials',
        detail: `Request Origin: ${requestOrigin}\nResponse ACAO: ${acao}\nAccess-Control-Allow-Credentials: true\nThe server reflects the request Origin header directly — any origin can read credentialed responses`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 3: Null origin with credentials ---
  if (acao.toLowerCase() === 'null' && hasCredentials) {
    findings.push({
      title: 'DETECT: CORS Null Origin Trusted with Credentials',
      detail: `Access-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: true\nNull origin can be exploited via sandboxed iframes (sandbox attribute without allow-same-origin)`,
      confidence: 'High',
    });
  }

  // --- Detection 4: Subdomain trust with credentials ---
  if (acao && hasCredentials && acao !== '*' && acao.toLowerCase() !== 'null') {
    const acaoHost = (() => {
      try { return new URL(acao).hostname; } catch (_) { return ''; }
    })();
    if (acaoHost) {
      const hostParts = host.toLowerCase().split('.');
      const acaoParts = acaoHost.toLowerCase().split('.');
      // Check if ACAO host is a subdomain of request host or vice versa (but not exact match)
      const hostRoot = hostParts.slice(-2).join('.');
      const acaoRoot = acaoParts.slice(-2).join('.');
      if (hostRoot === acaoRoot && acaoHost.toLowerCase() !== host.toLowerCase()) {
        findings.push({
          title: 'DETECT: CORS Subdomain Trust with Credentials',
          detail: `Access-Control-Allow-Origin: ${acao}\nRequest host: ${host}\nAccess-Control-Allow-Credentials: true\nSubdomain trust — if any subdomain is compromised (e.g., via XSS), it can read credentialed responses from this endpoint`,
          confidence: 'Medium',
        });
      }
    }
  }

  // --- Detection 5: Dangerous methods with overly permissive origin ---
  if (acam && (acao === '*' || (requestOrigin && acao === requestOrigin))) {
    const dangerousMethods = ['put', 'delete', 'patch'];
    const allowedDangerous = dangerousMethods.filter(m => acam.includes(m));
    if (allowedDangerous.length > 0) {
      findings.push({
        title: 'DETECT: CORS Allows Dangerous Methods with Permissive Origin',
        detail: `Access-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Methods: ${acam}\nDangerous methods allowed: ${allowedDangerous.join(', ').toUpperCase()}\nState-changing methods combined with permissive origin may allow cross-origin attacks`,
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-cors-misconfig:${host}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Craft a cross-origin request from an attacker-controlled page to confirm credential inclusion and data exfiltration\nSkill: ~/.claude/skills/cross-site-request-forgery/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
