/**
 * OpenHunt Detection: Cache Poisoning Surface
 * ID: hunt-cache-poisoning-surface
 * Category: Caching & Proxies
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/web-cache-deception/
 * Community overlap: hostname-in-response (complements — this detects cache-specific indicators beyond simple host reflection)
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
  const respBody = response.getBody()?.toText() ?? '';

  // Skip binary/large responses
  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // --- Detection 1: CDN cache HIT reflecting request headers (unkeyed header reflection) ---
  // Check if the response is cached by a CDN
  const cacheStatus = (
    respHeaders['cf-cache-status']?.[0] ??
    respHeaders['x-cache']?.[0] ??
    respHeaders['x-cache-status']?.[0] ??
    respHeaders['x-varnish-cache']?.[0] ??
    respHeaders['x-fastly-cache']?.[0] ??
    respHeaders['x-proxy-cache']?.[0] ??
    respHeaders['x-drupal-cache']?.[0] ??
    respHeaders['x-rack-cache']?.[0] ??
    ''
  ).toUpperCase();

  const isCached = cacheStatus.includes('HIT');

  // Unkeyed headers commonly used in cache poisoning
  const unkeyedHeaders = [
    'x-forwarded-host', 'x-host', 'x-forwarded-server',
    'x-original-url', 'x-rewrite-url', 'x-forwarded-scheme',
    'x-forwarded-proto', 'x-amz-server-side-encryption',
    'x-amz-website-redirect-location'
  ];

  // Check if any unkeyed header value is reflected in the response body
  for (const headerName of unkeyedHeaders) {
    const headerVal = reqHeaders[headerName]?.[0];
    if (headerVal && respBody.includes(headerVal)) {
      findings.push({
        title: `DETECT: Unkeyed Header Reflected (${headerName})`,
        detail: `Header "${headerName}: ${headerVal}" reflected in response body\nCached: ${isCached ? 'YES — CDN cache HIT detected' : 'Unknown'}\nThis is a cache poisoning vector — the header value appears in the response but may not be part of the cache key`,
        confidence: isCached ? 'High' : 'Medium',
      });
      break; // One finding per request is sufficient
    }
  }

  // --- Detection 2: Cache-Control: public on authenticated responses ---
  const cacheControl = (respHeaders['cache-control']?.[0] ?? '').toLowerCase();
  const hasAuthCookie = !!(
    reqHeaders['cookie']?.[0]?.match(/session|auth|token|jwt|sid|logged/i) ||
    reqHeaders['authorization']?.[0]
  );
  const isPublic = cacheControl.includes('public');
  const hasNoStore = cacheControl.includes('no-store');
  const hasPrivate = cacheControl.includes('private');

  if (hasAuthCookie && isPublic && !hasNoStore && !hasPrivate) {
    findings.push({
      title: 'DETECT: Public Cache on Authenticated Response',
      detail: `Response has Cache-Control: ${cacheControl}\nRequest contains auth cookies/headers\nAuthenticated content may be cached and served to other users`,
      confidence: 'High',
    });
  }

  // --- Detection 3: Vary header with overly broad or exploitable values ---
  const vary = (respHeaders['vary']?.[0] ?? '').toLowerCase();
  if (vary && isCached) {
    // Vary: User-Agent suggests cache key includes UA — but attackers can
    // still poison per-UA-bucket, and it indicates CDN caching is active
    if (vary.includes('user-agent') && !vary.includes('*')) {
      findings.push({
        title: 'DETECT: CDN Cached with Vary: User-Agent',
        detail: `Vary: ${vary}\nCDN cache status: ${cacheStatus}\nPer-User-Agent caching can be exploited with targeted UA strings to poison specific browser buckets`,
        confidence: 'Low',
      });
    }
  }

  // --- Detection 4: Next.js RSC headers indicating cache poisoning surface ---
  const hasRscHeader = !!(respHeaders['rsc'] || respHeaders['x-nextjs-cache']);
  const nextjsCache = (respHeaders['x-nextjs-cache']?.[0] ?? '').toUpperCase();
  if (hasRscHeader) {
    findings.push({
      title: 'DETECT: Next.js RSC Cache Surface',
      detail: `Next.js RSC headers detected\nX-Nextjs-Cache: ${nextjsCache || 'absent'}\nRSC: ${respHeaders['rsc']?.[0] ?? 'absent'}\nNext.js RSC responses can be poisoned via Rsc/Next-Router-State-Tree headers to serve malformed content`,
      confidence: 'Medium',
    });
  }

  // --- Detection 5: CDN/proxy fingerprints indicating multi-layer caching ---
  const serverHeader = (respHeaders['server']?.[0] ?? '').toLowerCase();
  const via = (respHeaders['via']?.[0] ?? '').toLowerCase();
  const indicators = [];
  if (respHeaders['cf-ray']) indicators.push('Cloudflare');
  if (respHeaders['x-amz-cf-id'] || respHeaders['x-amz-cf-pop']) indicators.push('CloudFront');
  if (respHeaders['x-served-by']?.[0]?.includes('cache-')) indicators.push('Fastly');
  if (serverHeader.includes('akamaighost') || respHeaders['x-akamai-transformed']) indicators.push('Akamai');
  if (via.includes('varnish') || respHeaders['x-varnish']) indicators.push('Varnish');
  if (serverHeader.includes('cloudflare')) indicators.push('Cloudflare-Server');

  // Multi-layer proxy (multiple CDNs/caches) increases poisoning surface
  if (indicators.length >= 2) {
    findings.push({
      title: 'DETECT: Multi-Layer Cache/Proxy Infrastructure',
      detail: `Detected: ${indicators.join(', ')}\nMultiple caching layers increase cache poisoning surface — each layer may normalize or key differently`,
      confidence: 'Medium',
    });
  }

  // --- Detection 6: Alt-Svc header — potential H2/H3 cache key pollution ---
  const altSvc = respHeaders['alt-svc']?.[0];
  if (altSvc && isCached) {
    findings.push({
      title: 'DETECT: Alt-Svc on Cached Response',
      detail: `Alt-Svc: ${altSvc.substring(0, 200)}\nCached response with Alt-Svc may enable protocol-level cache key pollution if Alt-Svc is unkeyed`,
      confidence: 'Low',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-cache-poisoning:${host}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test with param-miner or manual unkeyed header injection\nSkill: ~/.claude/skills/web-cache-deception/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
