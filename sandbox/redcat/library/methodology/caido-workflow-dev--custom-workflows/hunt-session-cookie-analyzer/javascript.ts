/**
 * OpenHunt Detection: Session Cookie Analyzer
 * ID: hunt-session-cookie-analyzer
 * Category: Authentication / Session Management
 * Colour: #a855f7
 * Dedup: per-host-cookieName
 * Skill refs: ~/.claude/skills/cookie-security/
 * Community overlap: SameSiteFinder (catalogs SameSite values), Cookie Reflection (detects cookie value in body)
 *   This workflow covers: missing Secure, missing HttpOnly, wildcard domain, long expiry, non-root path, sensitive cookie names, SameSite=None w/o Secure
 */
/**
 * Tracking / analytics cookie names — exclude from cookie-flag checks to suppress
 * false positives. These cookies are 3rd-party telemetry and not session/auth surface,
 * so flagging their Secure / SameSite / Domain attributes adds noise without signal.
 * Keep this list in sync across hunt-cookie-scope-creep, hunt-session-cookie-analyzer,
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
  const tls = request.getTls();
  const respHeaders = lowerHeaders(response.getHeaders());

  // Body size guard
  if ((response.getBody()?.length ?? 0) > 500000) return;

  const setCookies = respHeaders['set-cookie'] ?? [];
  if (setCookies.length === 0) return;

  // Session-like cookie name patterns
  const sessionNameRe = /^(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|connect\.sid|rack\.session|_session|session_id|session|token|access_token|admin_session|superuser_token|auth_token|sid|ssid|csrf_token|_csrf|XSRF-TOKEN)$/i;

  // Sensitive role cookie names (use looser boundary since _ is a word char)
  const sensitiveNameRe = /(admin|superuser|root|staff|moderator|privilege|sudo)/i;

  const findings = [];

  for (const rawCookie of setCookies) {
    // Parse cookie name
    const nameMatch = rawCookie.match(/^([^=]+)=/);
    if (!nameMatch) continue;
    const cookieName = nameMatch[1].trim();

    // Skip third-party tracking/analytics cookies — not session/auth surface
    if (isTrackingCookie(cookieName)) continue;

    const lowerCookie = rawCookie.toLowerCase();
    const hasSecure = /;\s*secure\b/i.test(rawCookie);
    const hasHttpOnly = /;\s*httponly\b/i.test(rawCookie);
    const sameSiteMatch = rawCookie.match(/;\s*samesite=(\w+)/i);
    const sameSiteValue = sameSiteMatch ? sameSiteMatch[1].toLowerCase() : null;
    const domainMatch = rawCookie.match(/;\s*domain=([^;]+)/i);
    const pathMatch = rawCookie.match(/;\s*path=([^;]+)/i);
    const maxAgeMatch = rawCookie.match(/;\s*max-age=(\d+)/i);
    const expiresMatch = rawCookie.match(/;\s*expires=([^;]+)/i);

    const isSessionCookie = sessionNameRe.test(cookieName);
    const isSensitiveName = sensitiveNameRe.test(cookieName);

    // Only analyze cookies that look session/auth related, or have sensitive names
    // Also analyze any cookie with security issues
    const isInteresting = isSessionCookie || isSensitiveName;

    // --- Check 1: Missing Secure flag on HTTPS ---
    if (tls && !hasSecure && isInteresting) {
      findings.push({
        slug: 'no-secure',
        cookieName,
        title: 'DETECT: Session Cookie Missing Secure Flag',
        detail: `Cookie "${cookieName}" set over HTTPS without Secure flag\nThe cookie will be sent over plain HTTP connections, exposing it to network interception\nSet-Cookie: ${rawCookie.substring(0, 200)}`,
      });
    }

    // --- Check 2: Missing HttpOnly flag ---
    if (!hasHttpOnly && isInteresting) {
      findings.push({
        slug: 'no-httponly',
        cookieName,
        title: 'DETECT: Session Cookie Missing HttpOnly',
        detail: `Cookie "${cookieName}" missing HttpOnly flag\nAccessible via JavaScript (document.cookie) — XSS can exfiltrate this cookie\nSet-Cookie: ${rawCookie.substring(0, 200)}`,
      });
    }

    // --- Check 3: SameSite=None without Secure ---
    if (sameSiteValue === 'none' && !hasSecure) {
      findings.push({
        slug: 'samesite-none-no-secure',
        cookieName,
        title: 'DETECT: SameSite=None Without Secure',
        detail: `Cookie "${cookieName}" has SameSite=None without Secure attribute\nModern browsers reject this combination, but older browsers may send the cookie cross-site without HTTPS\nSet-Cookie: ${rawCookie.substring(0, 200)}`,
      });
    }

    // --- Check 4: SameSite absent entirely (on session cookies) ---
    if (sameSiteValue === null && isSessionCookie) {
      findings.push({
        slug: 'no-samesite',
        cookieName,
        title: 'DETECT: Session Cookie Missing SameSite',
        detail: `Session cookie "${cookieName}" has no SameSite attribute\nBrowser defaults to Lax, but explicit SameSite=Strict or Lax is recommended\nOlder browsers default to None, enabling CSRF\nSet-Cookie: ${rawCookie.substring(0, 200)}`,
      });
    }

    // --- Check 5: Wildcard domain ---
    if (domainMatch) {
      const domain = domainMatch[1].trim();
      if (domain.startsWith('.')) {
        findings.push({
          slug: 'wildcard-domain',
          cookieName,
          title: 'DETECT: Cookie Wildcard Domain',
          detail: `Cookie "${cookieName}" scoped to wildcard domain: ${domain}\nAll subdomains of ${domain} receive this cookie — a compromised sibling subdomain can steal/manipulate it\nSet-Cookie: ${rawCookie.substring(0, 200)}`,
        });
      }
    }

    // --- Check 6: Very long expiry (>30 days) ---
    let expiryDays = null;
    if (maxAgeMatch) {
      const maxAgeSec = parseInt(maxAgeMatch[1], 10);
      expiryDays = maxAgeSec / 86400;
    } else if (expiresMatch) {
      try {
        const expiresDate = new Date(expiresMatch[1].trim());
        const now = new Date();
        expiryDays = (expiresDate.getTime() - now.getTime()) / (1000 * 86400);
      } catch { /* ignore parse errors */ }
    }

    if (expiryDays !== null && expiryDays > 30 && isInteresting) {
      findings.push({
        slug: 'long-expiry',
        cookieName,
        title: 'DETECT: Session Cookie Long Expiry',
        detail: `Cookie "${cookieName}" expires in ~${Math.round(expiryDays)} days (>30 days)\nLong-lived session cookies increase the window for stolen session replay\nSet-Cookie: ${rawCookie.substring(0, 200)}`,
      });
    }

    // --- Check 7: Non-root path ---
    if (pathMatch && isSessionCookie) {
      const cookiePath = pathMatch[1].trim();
      if (cookiePath !== '/') {
        findings.push({
          slug: 'non-root-path',
          cookieName,
          title: 'DETECT: Session Cookie Non-Root Path',
          detail: `Session cookie "${cookieName}" scoped to path: ${cookiePath}\nPath-scoped cookies may not protect all application routes, or may leak to unintended path hierarchies\nSet-Cookie: ${rawCookie.substring(0, 200)}`,
        });
      }
    }

    // --- Check 8: Sensitive role cookie names ---
    if (isSensitiveName && !isSessionCookie) {
      findings.push({
        slug: 'sensitive-name',
        cookieName,
        title: 'DETECT: Sensitive Cookie Name',
        detail: `Cookie name "${cookieName}" suggests elevated privilege or role\nInvestigate: can this cookie value be manipulated to escalate privileges?\nSet-Cookie: ${rawCookie.substring(0, 200)}`,
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-session-cookie-analyzer:${host}:${f.cookieName}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\n${f.detail}\nNext step: Verify cookie security attributes, test for session fixation, and check cross-site request behavior\nSkill: ~/.claude/skills/cookie-security/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
