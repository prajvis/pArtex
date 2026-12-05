/**
 * OpenHunt Detection: Open Redirect Collector
 * ID: hunt-open-redirect-collector
 * Category: SSRF & Request Manipulation
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/open-redirect/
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

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const host = request.getHost();
  const path = request.getPath();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respBody = response.getBody()?.toText() ?? '';

  // Known legitimate redirect targets to skip
  const legitimateHosts = [
    'google.com', 'accounts.google.com', 'facebook.com',
    'login.microsoftonline.com', 'github.com', 'apple.com',
    'amazonaws.com', 'cloudfront.net', 'googleapis.com',
    'gstatic.com', 'googleusercontent.com'
  ];

  const isLegitimate = (targetHost) => {
    if (!targetHost) return false;
    const lower = targetHost.toLowerCase();
    return legitimateHosts.some(lh => lower === lh || lower.endsWith('.' + lh));
  };

  const extractHost = (url) => {
    try {
      if (url.startsWith('//')) url = 'https:' + url;
      const u = new URL(url);
      return u.hostname;
    } catch (_) {
      return null;
    }
  };

  const findings = [];

  // --- Detection 1: HTTP redirect responses (301/302/303/307/308) ---
  if ([301, 302, 303, 307, 308].includes(code)) {
    const location = respHeaders['location']?.[0] ?? '';

    if (location) {
      // Protocol-relative redirect
      if (location.startsWith('//')) {
        const targetHost = extractHost(location);
        if (targetHost && targetHost.toLowerCase() !== host.toLowerCase() && !isLegitimate(targetHost)) {
          findings.push({
            title: 'DETECT: Protocol-Relative Open Redirect',
            detail: `${code} redirect to protocol-relative URL: ${location.substring(0, 300)}\nTarget host: ${targetHost}\nProtocol-relative URLs can redirect to attacker-controlled domains`,
            confidence: 'High',
          });
        }
      }
      // Absolute URL redirect
      else if (/^https?:\/\//i.test(location)) {
        const targetHost = extractHost(location);
        if (targetHost && targetHost.toLowerCase() !== host.toLowerCase() && !isLegitimate(targetHost)) {
          findings.push({
            title: 'DETECT: External Redirect',
            detail: `${code} redirect to external host: ${location.substring(0, 300)}\nRequest host: ${host}\nTarget host: ${targetHost}\nRedirects to a different domain may be exploitable as open redirects`,
            confidence: 'Medium',
          });
        }
      }
      // data: or javascript: URI in Location header
      else if (/^(data:|javascript:)/i.test(location)) {
        findings.push({
          title: 'DETECT: Dangerous URI Scheme in Redirect',
          detail: `${code} redirect to ${location.substring(0, 8)}... URI\nLocation: ${location.substring(0, 300)}\ndata: and javascript: URIs in Location headers can execute arbitrary content in the browser context`,
          confidence: 'High',
        });
      }
    }
  }

  // --- Detection 2: Meta refresh with external URL ---
  const metaRefreshPattern = /<meta\s+http-equiv\s*=\s*["']?refresh["']?\s+content\s*=\s*["'][^"']*url\s*=\s*(https?:\/\/[^"'\s>]+)/gi;
  let metaMatch;
  while ((metaMatch = metaRefreshPattern.exec(respBody)) !== null) {
    const targetUrl = metaMatch[1];
    const targetHost = extractHost(targetUrl);
    if (targetHost && targetHost.toLowerCase() !== host.toLowerCase() && !isLegitimate(targetHost)) {
      findings.push({
        title: 'DETECT: Meta Refresh Redirect to External Domain',
        detail: `Meta refresh tag redirects to: ${targetUrl.substring(0, 300)}\nTarget host: ${targetHost}\nMeta refresh can be used for open redirect if URL is user-controllable`,
        confidence: 'Medium',
      });
      break;
    }
  }

  // --- Detection 3: JS redirects to external domains ---
  const jsRedirectPatterns = [
    /location\.href\s*=\s*["'](https?:\/\/[^"']+)/gi,
    /location\.replace\(\s*["'](https?:\/\/[^"']+)/gi,
    /location\.assign\(\s*["'](https?:\/\/[^"']+)/gi,
    /window\.location\s*=\s*["'](https?:\/\/[^"']+)/gi,
  ];

  for (const pattern of jsRedirectPatterns) {
    let jsMatch;
    while ((jsMatch = pattern.exec(respBody)) !== null) {
      const targetUrl = jsMatch[1];
      const targetHost = extractHost(targetUrl);
      if (targetHost && targetHost.toLowerCase() !== host.toLowerCase() && !isLegitimate(targetHost)) {
        findings.push({
          title: 'DETECT: JavaScript Redirect to External Domain',
          detail: `JS redirect found: ${jsMatch[0].substring(0, 300)}\nTarget host: ${targetHost}\nJavaScript-based redirects may be exploitable if the URL is derived from user input`,
          confidence: 'Low',
        });
        break;
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-open-redirect:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test by modifying redirect parameter values to attacker-controlled domain\nSkill: ~/.claude/skills/open-redirect/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
