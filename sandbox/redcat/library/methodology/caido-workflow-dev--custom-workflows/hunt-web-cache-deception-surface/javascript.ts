/**
 * OpenHunt Detection: Web Cache Deception Surface
 * ID: hunt-web-cache-deception-surface
 * Category: Caching & Proxies
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/web-cache-deception/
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
  const respHeaders = lowerHeaders(response.getHeaders());
  const reqHeaders = lowerHeaders(request.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Size guard only — no binary skip (need to detect extension appending on various content types)
  if ((response.getBody()?.length ?? 0) > 500000) return;

  const respBody = response.getBody()?.toText() ?? '';
  const pathLower = path.toLowerCase();

  const findings = [];

  // --- Detection 1: Cache HIT responses with age > 0 ---
  const cacheStatus = (
    respHeaders['x-cache']?.[0] ??
    respHeaders['cf-cache-status']?.[0] ??
    respHeaders['x-cache-status']?.[0] ??
    respHeaders['x-varnish-cache']?.[0] ??
    respHeaders['x-fastly-cache']?.[0] ??
    respHeaders['x-proxy-cache']?.[0] ??
    ''
  ).toUpperCase();
  const isCached = cacheStatus.includes('HIT');

  const ageHeader = parseInt(respHeaders['age']?.[0] ?? '0', 10);
  if (isCached && ageHeader > 0) {
    findings.push({
      title: 'DETECT: Cache HIT with Age Header',
      detail: `Cache status: ${cacheStatus}\nAge: ${ageHeader}s\nConfirmed cached response — this endpoint stores responses in CDN/proxy cache and may be susceptible to web cache deception if authenticated content is cached`,
      confidence: 'Medium',
    });
  }

  // --- Detection 2: Extension appending — static ext but HTML response ---
  const staticExtRegex = /\.(css|js|jpg|jpeg|png|gif|ico|svg|woff2?|ttf|eot|webp|avif|bmp|pdf)$/i;
  if (staticExtRegex.test(pathLower) && contentType.includes('text/html') && code === 200) {
    findings.push({
      title: 'DETECT: Extension Appending — Static Ext Returns HTML',
      detail: `Path: ${path}\nRequest path ends with a static file extension but response is text/html (200)\nClassic web cache deception indicator — the server ignores the extension and serves the dynamic page, while the cache stores it as a static asset`,
      confidence: 'High',
    });
  }

  // --- Detection 3: Cacheable authenticated responses ---
  const hasAuthCookie = !!(
    reqHeaders['cookie']?.[0]?.match(/session|auth|token|jwt|sid|logged|connect\.sid/i) ||
    reqHeaders['authorization']?.[0]
  );
  const cacheControl = (respHeaders['cache-control']?.[0] ?? '').toLowerCase();
  const pragma = (respHeaders['pragma']?.[0] ?? '').toLowerCase();
  const hasNoStore = cacheControl.includes('no-store');
  const hasNoCache = pragma.includes('no-cache') && !cacheControl;
  const hasPrivate = cacheControl.includes('private');

  if (
    hasAuthCookie &&
    code === 200 &&
    contentType.includes('text/html') &&
    !hasNoStore &&
    !hasPrivate &&
    !hasNoCache
  ) {
    findings.push({
      title: 'DETECT: Cacheable Authenticated HTML Response',
      detail: `Cache-Control: ${cacheControl || '(absent)'}\nPragma: ${pragma || '(absent)'}\nAuthenticated request returns 200 HTML without no-store/private directives\nThis response may be cached by intermediate proxies — append a static extension to the URL and check if the authenticated content is stored`,
      confidence: 'High',
    });
  }

  // --- Detection 4: Dynamic responses missing cache directives ---
  if (
    code === 200 &&
    contentType.includes('text/html') &&
    !respHeaders['cache-control']?.[0] &&
    !pragma.includes('no-cache')
  ) {
    findings.push({
      title: 'DETECT: Dynamic Response Missing Cache Directives',
      detail: `No Cache-Control header and no Pragma: no-cache on 200 HTML response\nWithout explicit cache directives, intermediate proxies/CDNs may apply default caching rules and store dynamic content`,
      confidence: 'Medium',
    });
  }

  // --- Detection 5: Unkeyed header reflection ---
  const unkeyedHeaders = [
    'x-forwarded-host', 'x-host', 'x-forwarded-scheme',
    'x-forwarded-proto', 'x-original-url', 'x-rewrite-url'
  ];
  for (const headerName of unkeyedHeaders) {
    const headerVal = reqHeaders[headerName]?.[0];
    if (headerVal && respBody.includes(headerVal)) {
      findings.push({
        title: `DETECT: Unkeyed Header Reflected (${headerName})`,
        detail: `Header "${headerName}: ${headerVal}" reflected in response body\nCached: ${isCached ? 'YES' : 'Unknown'}\nIf this response is cached, the reflected value can poison all users receiving the cached page`,
        confidence: isCached ? 'High' : 'Medium',
      });
      break;
    }
  }

  // --- Detection 6: URL delimiter probes in request path ---
  const delimiterPatterns = [
    { pattern: /;[^/]*\./, name: 'semicolon-dot delimiter' },
    { pattern: /%00/, name: 'null byte' },
    { pattern: /%23/, name: 'encoded hash' },
    { pattern: /%2e%2e%2f/i, name: 'encoded path traversal' },
    { pattern: /%2f/i, name: 'encoded slash' },
  ];
  for (const dp of delimiterPatterns) {
    if (dp.pattern.test(path) && code === 200) {
      findings.push({
        title: `DETECT: URL Delimiter in Path (${dp.name})`,
        detail: `Path: ${path}\nDelimiter: ${dp.name}\nURL delimiter tricks can cause path confusion between the origin server and cache — the cache may interpret the path differently than the application server`,
        confidence: 'Medium',
      });
      break;
    }
  }

  // --- Detection 7: Cache poisoning via protocol downgrade headers ---
  const poisonHeaders = [
    { header: 'x-forwarded-ssl', value: 'off', name: 'X-Forwarded-SSL: off' },
    { header: 'x-forwarded-scheme', value: 'http', name: 'X-Forwarded-Scheme: http' },
    { header: 'x-forwarded-proto', value: 'http', name: 'X-Forwarded-Proto: http' },
  ];
  for (const ph of poisonHeaders) {
    const reqVal = reqHeaders[ph.header]?.[0]?.toLowerCase();
    if (reqVal === ph.value) {
      // Check if the response contains redirect or protocol downgrade
      const location = respHeaders['location']?.[0] ?? '';
      if (location.startsWith('http://') || code === 301 || code === 302) {
        findings.push({
          title: `DETECT: Cache Poisoning via ${ph.name}`,
          detail: `Request header: ${ph.name}\nResponse: ${code} ${location ? 'Location: ' + location : ''}\nProtocol downgrade header triggers redirect — if this response is cached, all users receive the poisoned redirect. This is a web cache poisoning vulnerability.`,
          confidence: isCached ? 'High' : 'Medium',
        });
        break;
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-wcd-surface:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test by appending static extensions to authenticated pages and checking if private content is cached and served to unauthenticated users\nSkill: ~/.claude/skills/web-cache-deception/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
