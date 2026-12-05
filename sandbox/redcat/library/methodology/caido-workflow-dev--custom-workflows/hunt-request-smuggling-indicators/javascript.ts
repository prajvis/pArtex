/**
 * OpenHunt Detection: Request Smuggling Indicators
 * ID: hunt-request-smuggling-indicators
 * Category: SSRF & Request Manipulation
 * Colour: #f97316
 * Dedup: per-host
 * Skill refs: ~/.claude/skills/request-smuggling/
 * Community overlap: content-length-mismatch (complements — community checks CL vs actual body size; this checks for smuggling infrastructure indicators), multiple-server-headers (complements — community detects multiple Server values; this uses that as one of many multi-hop proxy signals)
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

  const findings = [];

  // --- Detection 1: Both Transfer-Encoding and Content-Length in request ---
  const reqTE = reqHeaders['transfer-encoding']?.[0];
  const reqCL = reqHeaders['content-length']?.[0];
  if (reqTE && reqCL) {
    findings.push({
      title: 'DETECT: TE+CL Coexistence in Request',
      detail: `Request has both Transfer-Encoding: ${reqTE} and Content-Length: ${reqCL}\nThis is the primary condition for CL.TE or TE.CL request smuggling — front-end and back-end may disagree on body boundaries`,
      confidence: 'High',
    });
  }

  // --- Detection 2: Multi-hop proxy indicators in response ---
  const serverHeader = (respHeaders['server']?.[0] ?? '').toLowerCase();
  const xPoweredBy = (respHeaders['x-powered-by']?.[0] ?? '').toLowerCase();
  const via = respHeaders['via']?.[0] ?? '';

  const proxyIndicators = [];

  // Different server technologies suggest reverse proxy + backend
  if (serverHeader && xPoweredBy) {
    const serverTech = serverHeader.includes('nginx') ? 'nginx' :
      serverHeader.includes('apache') ? 'apache' :
      serverHeader.includes('cloudflare') ? 'cloudflare' :
      serverHeader.includes('openresty') ? 'openresty' : '';
    const backendTech = xPoweredBy.includes('express') ? 'express' :
      xPoweredBy.includes('asp.net') ? 'asp.net' :
      xPoweredBy.includes('php') ? 'php' :
      xPoweredBy.includes('django') ? 'django' :
      xPoweredBy.includes('flask') ? 'flask' : '';
    if (serverTech && backendTech) {
      proxyIndicators.push(`Server: ${serverTech} + X-Powered-By: ${backendTech}`);
    }
  }

  // Via header indicates proxy chain
  if (via) {
    const viaEntries = via.split(',').map(v => v.trim());
    if (viaEntries.length >= 1) {
      proxyIndicators.push(`Via: ${via.substring(0, 200)}`);
    }
  }

  // CDN + different origin server
  const hasCDN = !!(respHeaders['cf-ray'] || respHeaders['x-amz-cf-id'] ||
    respHeaders['x-served-by']?.[0]?.includes('cache-') ||
    serverHeader.includes('akamaighost'));
  const cdnName = respHeaders['cf-ray'] ? 'Cloudflare' :
    respHeaders['x-amz-cf-id'] ? 'CloudFront' :
    respHeaders['x-served-by']?.[0]?.includes('cache-') ? 'Fastly' :
    serverHeader.includes('akamaighost') ? 'Akamai' : '';

  if (hasCDN && xPoweredBy) {
    proxyIndicators.push(`CDN: ${cdnName} + Backend: ${xPoweredBy}`);
  }

  // X-Forwarded-For in response (unusual — suggests proxy misconfiguration)
  if (respHeaders['x-forwarded-for']) {
    proxyIndicators.push(`X-Forwarded-For leaked in response: ${respHeaders['x-forwarded-for'][0].substring(0, 100)}`);
  }

  if (proxyIndicators.length >= 2) {
    findings.push({
      title: 'DETECT: Multi-Hop Proxy Infrastructure',
      detail: `Indicators: ${proxyIndicators.join(' | ')}\nMultiple proxy/server layers increase request smuggling surface — each layer may parse HTTP differently`,
      confidence: 'Medium',
    });
  }

  // --- Detection 3: H2C upgrade header in request ---
  const connectionHeader = (reqHeaders['connection']?.[0] ?? '').toLowerCase();
  const upgradeHeader = (reqHeaders['upgrade']?.[0] ?? '').toLowerCase();
  if (upgradeHeader.includes('h2c') || connectionHeader.includes('upgrade') && upgradeHeader) {
    findings.push({
      title: 'DETECT: H2C Upgrade Request',
      detail: `Connection: ${connectionHeader}\nUpgrade: ${upgradeHeader}\nH2C upgrade can be exploited for request smuggling if the front-end proxy forwards the upgrade to the backend`,
      confidence: 'Medium',
    });
  }

  // --- Detection 4: Connection header with hop-by-hop manipulation ---
  if (connectionHeader && connectionHeader !== 'keep-alive' && connectionHeader !== 'close') {
    const hopByHopValues = connectionHeader.split(',').map(v => v.trim().toLowerCase());
    const suspicious = hopByHopValues.filter(v =>
      v !== 'keep-alive' && v !== 'close' && v !== 'upgrade' && v !== 'te' && v.length > 0
    );
    if (suspicious.length > 0) {
      findings.push({
        title: 'DETECT: Suspicious Connection Header Values',
        detail: `Connection: ${connectionHeader}\nSuspicious hop-by-hop values: ${suspicious.join(', ')}\nCustom Connection header values can cause proxy header stripping — a vector for request smuggling and header injection`,
        confidence: 'Low',
      });
    }
  }

  // --- Detection 5: HTTP/2 downgrade indicators ---
  const altSvc = respHeaders['alt-svc']?.[0] ?? '';
  if (altSvc && (altSvc.includes('h2=') || altSvc.includes('h3='))) {
    if (proxyIndicators.length >= 1) {
      findings.push({
        title: 'DETECT: HTTP/2 Downgrade Surface',
        detail: `Alt-Svc: ${altSvc.substring(0, 200)}\nProxy indicators: ${proxyIndicators.join(', ')}\nHTTP/2 to HTTP/1.1 downgrade at proxy boundary creates H2.CL and H2.TE smuggling vectors`,
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-req-smuggling:${host}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Use HTTP request smuggling detection tools (smuggler.py, HTTP/2 smuggling PoCs) to confirm\nSkill: ~/.claude/skills/request-smuggling/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
