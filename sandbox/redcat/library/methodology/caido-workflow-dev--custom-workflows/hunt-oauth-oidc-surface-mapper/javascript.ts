/**
 * OpenHunt Detection: OAuth / OIDC Surface Mapper
 * ID: hunt-oauth-oidc-surface-mapper
 * Category: Authentication
 * Colour: #a855f7
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/oauth-misconfiguration/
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
  const query = request.getQuery() ?? '';
  const respHeaders = lowerHeaders(response.getHeaders());
  const respBody = response.getBody()?.toText() ?? '';
  const reqBody = request.getBody()?.toText() ?? '';
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const url = `${path}${query ? '?' + query : ''}`;

  // Body size guard
  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // --- Detection 1: OAuth/OIDC endpoints ---
  const oauthPathRe = /\/(oauth|oauth2|authorize|token|userinfo|callback|\.well-known\/openid-configuration|\.well-known\/oauth-authorization-server|login\/oauth|auth\/realms)(\/|$|\?)/i;
  if (oauthPathRe.test(path) && code >= 200 && code < 400) {
    findings.push({
      slug: 'oauth-endpoint',
      title: 'DETECT: OAuth/OIDC Endpoint',
      detail: `OAuth/OIDC endpoint detected: ${path}\nStatus: ${code}\nMap all OAuth endpoints to understand the authorization flow`,
    });
  }

  // --- Detection 2: Implicit flow (response_type=token) ---
  const implicitFlowRe = /response_type=token(?:&|$)/i;
  if (implicitFlowRe.test(query) || implicitFlowRe.test(reqBody)) {
    findings.push({
      slug: 'implicit-flow',
      title: 'DETECT: OAuth Implicit Flow',
      detail: `Implicit flow detected (response_type=token) in ${implicitFlowRe.test(query) ? 'query string' : 'request body'}\nPath: ${path}\nImplicit flow exposes tokens in URL fragments — test for token leakage via Referer header and browser history`,
    });
  }

  // --- Detection 3: Missing state parameter in authorization request ---
  const isAuthzRequest = /response_type=/i.test(query) || /response_type=/i.test(reqBody);
  if (isAuthzRequest) {
    const hasState = /state=/i.test(query) || /state=/i.test(reqBody);
    if (!hasState) {
      findings.push({
        slug: 'missing-state',
        title: 'DETECT: OAuth Missing State Parameter',
        detail: `Authorization request missing state parameter — CSRF vector\nPath: ${path}\nAn attacker can initiate OAuth flow and trick victim into completing it with attacker's code/token`,
      });
    }
  }

  // --- Detection 4: Missing nonce in OIDC requests ---
  if (isAuthzRequest && (/openid/i.test(query) || /openid/i.test(reqBody))) {
    const hasNonce = /nonce=/i.test(query) || /nonce=/i.test(reqBody);
    if (!hasNonce) {
      findings.push({
        slug: 'missing-nonce',
        title: 'DETECT: OIDC Missing Nonce Parameter',
        detail: `OIDC authorization request missing nonce parameter\nPath: ${path}\nMissing nonce allows replay attacks with stolen ID tokens`,
      });
    }
  }

  // --- Detection 5: client_secret in query string or URL ---
  if (/client_secret=/i.test(query)) {
    findings.push({
      slug: 'client-secret-url',
      title: 'DETECT: Client Secret in Query String',
      detail: `client_secret exposed in URL query string\nPath: ${path}\nClient secrets in URLs leak via Referer headers, server logs, and browser history — must be in POST body only`,
    });
  }

  // --- Detection 6: redirect_uri with path traversal ---
  const redirectUriMatch = url.match(/redirect_uri=([^&]*)/i) || reqBody.match(/redirect_uri=([^&]*)/i);
  if (redirectUriMatch) {
    const redirectValue = decodeURIComponent(redirectUriMatch[1]);
    if (/\/\.\.\//i.test(redirectValue) || /%2e%2e%2f/i.test(redirectUriMatch[1]) || /%252e/i.test(redirectUriMatch[1])) {
      findings.push({
        slug: 'redirect-uri-traversal',
        title: 'DETECT: OAuth redirect_uri Path Traversal',
        detail: `redirect_uri contains path traversal: ${redirectValue}\nPath: ${path}\nTest if traversal bypasses redirect_uri validation to redirect tokens to attacker-controlled paths`,
      });
    }
  }

  // --- Detection 7: OAuth code in Location header ---
  if (code >= 300 && code < 400) {
    const location = respHeaders['location']?.[0] ?? '';
    if (/[?&]code=[a-zA-Z0-9._~-]{8,}/i.test(location)) {
      findings.push({
        slug: 'code-in-redirect',
        title: 'DETECT: OAuth Code in Redirect',
        detail: `Authorization code found in redirect Location header\nRedirect: ${location.substring(0, 200)}\nVerify code is single-use, short-lived, and bound to client_id and redirect_uri`,
      });
    }
  }

  // --- Detection 8: Known OAuth provider endpoints ---
  const providerRe = /login\.microsoftonline\.com|accounts\.google\.com|cognito-idp\.[a-z0-9-]+\.amazonaws\.com|auth0\.com|okta\.com/i;
  if (providerRe.test(host) || providerRe.test(respBody.substring(0, 5000))) {
    findings.push({
      slug: 'oauth-provider',
      title: 'DETECT: Known OAuth Provider',
      detail: `Known OAuth/OIDC provider detected: ${host}\nPath: ${path}\nIdentify provider-specific misconfigurations (Azure AD tenant enumeration, Google OAuth scope escalation, Cognito user pool enumeration)`,
    });
  }

  // --- Detection 9: postMessage accepting any origin ---
  if (contentType.includes('text/html') && code >= 200 && code < 300) {
    const postMessageRe = /postMessage\s*\([^)]*,\s*['"][*]['"]\s*\)/;
    if (postMessageRe.test(respBody)) {
      findings.push({
        slug: 'postmessage-wildcard',
        title: 'DETECT: postMessage Wildcard Origin in OAuth Flow',
        detail: `postMessage with wildcard origin (*) found in response\nPath: ${path}\nTokens sent via postMessage with '*' origin can be intercepted by any window — test for token theft`,
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-oauth-oidc-surface-mapper:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\n${f.detail}\nNext step: Map full OAuth flow, test redirect_uri manipulation, check token binding and expiry\nSkill: ~/.claude/skills/oauth-misconfiguration/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
