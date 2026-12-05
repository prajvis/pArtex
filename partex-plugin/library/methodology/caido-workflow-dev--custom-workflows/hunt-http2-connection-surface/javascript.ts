/**
 * OpenHunt Detection: HTTP/2 Connection Surface
 * ID: hunt-http2-connection-surface
 * Category: Infrastructure (Derived)
 * Colour: #3b82f6
 * Dedup: per-host
 * Skill refs: ~/.claude/skills/reverse-proxy-misconfiguration/
 * Community overlap: none
 */
/**
 * Tracking / analytics cookie names — exclude wildcard-Domain check below.
 * Tracking cookies routinely use wildcard domains by design; flagging them
 * as connection-coalescing surface is pure noise.
 */
const TRACKING_COOKIE_RE = /^(?:_ga(?:_[A-Z0-9]+)?|_gid|_gat(?:_.+)?|_gcl_(?:au|aw|dc|gb|ha)|AMP_TOKEN|__gads|__gpi|__gpi_optout|test_cookie|_dc_gtm_[A-Za-z0-9_-]+|__utm[a-z_]*|_fbp|_fbc|fr|IDE|DSID|FLC|AID|TAID|NID|MUID|_clck|_clsk|ANONCHK|_uetsid|_uetvid|SRM_B|_uetmsclkid|_hjSessionUser_[A-Za-z0-9]+|_hjSession_[A-Za-z0-9]+|_hjid|_hjFirstSeen|_hjAbsoluteSessionInProgress|_hjIncludedInSample|_hjTLDTest|_hjSessionRejected|bcookie|bscookie|lidc|UserMatchHistory|AnalyticsSyncHistory|li_(?:gc|mc|sugr|alerts)|personalization_id|guest_id|_twitter_sess|_pin_unauth|_pinterest_sess|_pinterest_cm|ttwid|_ttp|_tt_enable_cookie|__cf_bm|__cfduid|__cfwaitingroom|_pk_(?:id|ses|ref|cvar|hsr)\.[A-Za-z0-9._]+|_ym_(?:uid|d|isad|visorc(?:_[a-z0-9]+)?|metrika_enabled)|yabs-sid|ajs_anonymous_id|ajs_user_id|ajs_group_id|mp_[a-f0-9]+_mixpanel|optimizelyEndUserId|optimizelyBuckets|optimizelyPendingLogEvents|amplitude_id(?:_[a-z0-9_]+)?|AMP_[A-Z0-9_]+|_ce\.(?:s|gtldge|irv|clock_event|clock_data)|intercom-(?:id|session|device-id)-[A-Za-z0-9]+|s_(?:cc|sq|vi|fid|nr|ppv)|__hssc|__hssrc|__hstc|hubspotutk|__qca|_scor_uid|tk_(?:ai|qs|lr|or|r3d))$/i;

function isTrackingCookie(name) {
  return TRACKING_COOKIE_RE.test(name);
}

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
  const respHeaders = lowerHeaders(response.getHeaders());

  // Helper: get first value of a header (case-insensitive keys already normalised by Caido)
  const h = (name) => (respHeaders[name.toLowerCase()]?.[0] ?? '').toLowerCase();
  const hRaw = (name) => respHeaders[name.toLowerCase()]?.[0] ?? '';

  const indicators = [];

  // --- A) HTTP/2 support indicators ---
  const altSvc = hRaw('alt-svc');
  if (altSvc) {
    if (/\bh3\b/i.test(altSvc)) {
      indicators.push('Alt-Svc: h3 — HTTP/3 (QUIC) advertised; removes IP-match requirement for connection coalescing, expanding attack surface');
    } else if (/\bh2\b/i.test(altSvc)) {
      indicators.push('Alt-Svc: h2 — HTTP/2 support advertised via Alt-Svc header');
    }
  }

  const upgrade = h('upgrade');
  if (upgrade.includes('h2c') || upgrade.includes('h2')) {
    indicators.push('Upgrade: h2/h2c — server is offering HTTP/2 upgrade from HTTP/1.1 cleartext');
  }

  // --- B) Connection coalescing risk factors ---
  // Wildcard TLS domain combined with HTTP/2 support
  const setCookieHeaders = respHeaders['set-cookie'] ?? [];
  for (const cookieVal of setCookieHeaders) {
    const nameMatch = cookieVal.match(/^([^=]+)=/);
    const cookieName = nameMatch ? nameMatch[1].trim() : '';
    if (isTrackingCookie(cookieName)) continue; // skip tracking cookies — wildcard Domain is normal for them
    if (/Domain=\.[a-z0-9-]+\.[a-z]{2,}/i.test(cookieVal) && (altSvc && /\bh2\b/i.test(altSvc))) {
      const domainMatch = cookieVal.match(/Domain=(\.[a-z0-9.-]+)/i);
      const domain = domainMatch ? domainMatch[1] : 'wildcard domain';
      indicators.push(`Set-Cookie with wildcard Domain (${domain}) + HTTP/2 — connection coalescing surface: browsers may reuse a single HTTP/2 connection for multiple origins sharing the wildcard TLS cert`);
      break;
    }
  }

  // --- C) Proxy layer indicators ---
  const serverHeader = h('server');
  if (serverHeader.includes('envoy')) {
    indicators.push('Server: envoy — Envoy proxy detected; common in connection coalescing and routing misconfiguration scenarios');
  }

  const viaHeader = hRaw('via');
  if (viaHeader && altSvc && /\bh2\b/i.test(altSvc)) {
    indicators.push(`Via: ${viaHeader} + HTTP/2 — proxy-terminated HTTP/2 connection; downstream proxy may strip or mishandle HTTP/2 framing`);
  }

  const cfRay = hRaw('CF-Ray') || hRaw('cf-ray');
  const xCdn = hRaw('X-CDN') || hRaw('x-cdn');
  if ((cfRay || xCdn) && altSvc && /\bh3\b/i.test(altSvc)) {
    const cdnLabel = cfRay ? 'Cloudflare (CF-Ray)' : 'CDN (X-CDN)';
    indicators.push(`${cdnLabel} + Alt-Svc: h3 — CDN-terminated HTTP/2 with QUIC support; connection coalescing risk applies across CDN edge nodes`);
  }

  // --- D) HTTP/2-specific features ---
  // Alt-Svc with h3=":443" specifically (QUIC, removes IP-match requirement)
  if (/h3=":443"/i.test(altSvc)) {
    indicators.push('Alt-Svc: h3=":443" — QUIC on port 443; HTTP/3 connection coalescing does not require IP address matching, significantly expanding coalescing attack surface');
  }

  // :status pseudo-header presence (HTTP/2 binary framing — unusual to see in HTTP/1.1 proxied responses)
  if (respHeaders[':status']) {
    indicators.push(':status pseudo-header present in response — HTTP/2 binary framing indicator; suggests direct HTTP/2 connection or proxy that leaks framing metadata');
  }

  if (indicators.length === 0) return;

  // --- Create single per-host finding ---
  const dedupeKey = `detect:hunt-http2:${host}`;

  const indicatorList = indicators.map((ind, i) => `${i + 1}. ${ind}`).join('\n');
  const hasH3 = /\bh3\b/i.test(altSvc);
  const confidence = hasH3 || indicators.length >= 3 ? 'High' : 'Medium';

  await sdk.findings.create({
    title: 'DETECT: HTTP/2 Connection Surface',
    description: `Host: ${host}\nConfidence: ${confidence}\nHTTP/2 or HTTP/3 support detected with potential connection coalescing or protocol-level attack surface:\n\n${indicatorList}\n\nNext step: Enumerate other subdomains sharing the same TLS certificate and test whether HTTP/2 connection coalescing allows cross-origin request injection. Review CONTINUATION flood (CVE-2023-44487) exposure and proxy-layer HTTP/2 downgrade handling.\nSkill: ~/.claude/skills/reverse-proxy-misconfiguration/`,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
