/**
 * OpenHunt Detection: Cookie Scope Creep Detector
 * ID: hunt-cookie-scope-creep
 * Category: Headers & Security Configuration
 * Colour: #a855f7
 * Dedup: per-host (one finding per domain, not per URL)
 * Skill refs: ~/.claude/skills/reverse-proxy-misconfiguration/
 * Community overlap: none
 * Note: Session cookie domain/security checks are handled by hunt-session-cookie-analyzer.
 *   This workflow focuses on non-session cookie scope creep and credential storage in Web Storage APIs.
 */
/**
 * Tracking / analytics cookie names — exclude from cookie-flag checks to suppress
 * false positives. Keep in sync with hunt-session-cookie-analyzer,
 * hunt-http2-connection-surface, hunt-cryptographic-exploitation-surface.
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

  const host = request.getHost();
  const path = request.getPath();
  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // Session cookie name pattern — these are handled by hunt-session-cookie-analyzer
  const sessionRe = /session|auth|token|sid|jwt|login|user/i;

  // --- Detection 1: Non-session cookies with overly broad Domain attribute ---
  const setCookies = respHeaders['set-cookie'] ?? [];
  for (const cookie of setCookies) {
    const cookieLower = cookie.toLowerCase();
    const nameMatch = cookie.match(/^([^=]+)=/);
    const cookieName = nameMatch ? nameMatch[1].trim() : 'unknown';

    // Skip session cookies — already covered by hunt-session-cookie-analyzer
    if (sessionRe.test(cookieName)) continue;

    // Skip third-party tracking/analytics cookies — broad Domain= is their normal scope
    if (isTrackingCookie(cookieName)) continue;

    // Extract domain attribute
    const domainMatch = cookieLower.match(/;\s*domain\s*=\s*\.?([^;\s]+)/);
    if (domainMatch) {
      const cookieDomain = domainMatch[1];
      // Flag if cookie domain is a parent of the request host (scope creep)
      // e.g., Set on sub.example.com but domain=.example.com
      if (host !== cookieDomain && host.endsWith('.' + cookieDomain)) {
        findings.push({
          title: 'DETECT: Non-Session Cookie with Broad Domain Scope',
          detail: `Cookie "${cookieName}" set on ${host} with domain=.${cookieDomain}\nAll subdomains of ${cookieDomain} will receive this cookie\nBroad-scoped non-session cookies can leak tracking data, feature flags, or preferences across subdomains and enable cookie tossing`,
          confidence: 'Medium',
        });
      }
    }
  }

  // --- Detection 2: Credentials in localStorage/sessionStorage (JS responses) ---
  const isJS = contentType.includes('javascript') || contentType.includes('ecmascript');
  if (isJS) {
    const storagePatterns = [
      { re: /localStorage\.setItem\s*\(\s*["'](token|access_token|auth_token|jwt|session|api_key|secret|password|refresh_token)["']/gi, type: 'localStorage' },
      { re: /sessionStorage\.setItem\s*\(\s*["'](token|access_token|auth_token|jwt|session|api_key|secret|password|refresh_token)["']/gi, type: 'sessionStorage' },
      { re: /localStorage\s*\[\s*["'](token|access_token|auth_token|jwt|session|api_key|secret|password|refresh_token)["']\s*\]\s*=/gi, type: 'localStorage' },
      { re: /sessionStorage\s*\[\s*["'](token|access_token|auth_token|jwt|session|api_key|secret|password|refresh_token)["']\s*\]\s*=/gi, type: 'sessionStorage' },
    ];

    for (const { re, type } of storagePatterns) {
      const match = re.exec(respBody);
      if (match) {
        findings.push({
          title: `DETECT: Credential Storage in ${type}`,
          detail: `Pattern: ${match[0].substring(0, 100)}\nStoring auth tokens in ${type} makes them accessible to XSS — any script on the page can read them\nPrefer HttpOnly cookies for session tokens`,
          confidence: 'Medium',
        });
        break; // One finding per type is sufficient
      }
    }
  }

  // --- Create findings (dedupe per host, not per path) ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-cookie-scope:${host}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test cookie tossing from sibling subdomains. Check for XSS on subdomains that receive broad-scoped cookies.\nSkill: ~/.claude/skills/reverse-proxy-misconfiguration/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
