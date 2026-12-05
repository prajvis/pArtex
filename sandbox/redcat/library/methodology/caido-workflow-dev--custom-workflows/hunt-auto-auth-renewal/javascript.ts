/**
 * OpenHunt Detection: Auto Auth Renewal
 * ID: hunt-auto-auth-renewal
 * Category: Session Management
 * Colour: #22c55e
 * Dedup: per-host
 * Skill refs: ~/.claude/skills/account-takeover/
 * Community overlap: none (no community workflows handle automatic auth renewal)
 *
 * Automatically renews expired authentication tokens before requests
 * are sent. Supports Bearer tokens, session cookies, custom headers,
 * and JWTs. Detects expiry via JWT exp claim or configurable max age.
 *
 * SETUP:
 *   1. Edit the CONFIG object below for your target application
 *   2. Enable the workflow in Caido's Automate tab
 *   3. Ensure your target is in scope
 *   4. Replay requests — auth will be refreshed automatically
 *
 * HOW IT WORKS:
 *   - Triggers on every outgoing request (on-intercept-request)
 *   - Checks if the cached token is expired (JWT exp or max age)
 *   - If expired, sends a login/refresh request to obtain a new token
 *   - Injects the fresh token into the outgoing request header/cookie
 *   - Skips requests to the auth endpoints themselves (no infinite loop)
 *
 * SUPPORTED AUTH TYPES:
 *   - 'bearer'        → Authorization: Bearer <token>
 *   - 'cookie'        → Cookie: <name>=<value>
 *   - 'custom-header' → <HeaderName>: <value>  (API keys, X-Auth-Token, etc.)
 *
 * TOKEN EXTRACTION:
 *   - JSON body: dot-notation path (e.g. 'data.access_token')
 *   - Set-Cookie header: extracts by cookie name
 *   - Plain text body: uses entire response body as token
 *
 * JWT HANDLING:
 *   - Automatically detects JWT format (eyJ... three-part base64url)
 *   - Reads the exp claim and refreshes before expiry (configurable buffer)
 *   - Falls back to max-age timer for non-JWT tokens
 */

// ================================================================
//  CONFIGURATION — Edit these values for your target application
// ================================================================
const CONFIG = {
  // ----- Auth mechanism -----
  // 'bearer'        → Sets Authorization: Bearer <token>
  // 'cookie'        → Sets/updates a named cookie
  // 'custom-header' → Sets a custom header with the token value
  authType: 'bearer',

  // Header name when authType is 'custom-header'
  customHeaderName: 'X-Auth-Token',

  // Cookie name when authType is 'cookie'
  cookieName: 'session_id',

  // ----- Login endpoint -----
  // The endpoint that returns a fresh auth token
  loginUrl: 'https://target.example.com/api/auth/login',
  loginMethod: 'POST',
  loginContentType: 'application/json',
  // Examples:
  //   JSON: JSON.stringify({ username: 'user', password: 'pass' })
  //   Form: 'username=user&password=pass'  (set loginContentType to 'application/x-www-form-urlencoded')
  loginBody: JSON.stringify({
    username: 'your-username',
    password: 'your-password',
  }),
  // Additional headers for login request (optional)
  loginExtraHeaders: {},

  // ----- Refresh token endpoint (optional) -----
  // Leave refreshUrl empty to always use the login endpoint.
  // If set, the workflow tries the refresh endpoint first, then
  // falls back to login if the refresh token is missing or expired.
  // Use {{REFRESH_TOKEN}} as a placeholder in refreshBody — it will
  // be replaced with the cached refresh token at runtime.
  refreshUrl: '',
  refreshMethod: 'POST',
  refreshContentType: 'application/json',
  refreshBody: JSON.stringify({
    refresh_token: '{{REFRESH_TOKEN}}',
  }),

  // ----- Token extraction from login/refresh response -----
  // Dot-notation path in JSON response body
  // Examples: 'access_token', 'data.token', 'result.jwt', 'token'
  tokenJsonPath: 'access_token',

  // Path to refresh token in response (for OAuth2 refresh_token flow)
  refreshTokenJsonPath: 'refresh_token',

  // Set true to extract token from Set-Cookie header instead of body
  extractFromSetCookie: false,

  // ----- Expiry / refresh timing -----
  // Seconds before JWT exp claim to trigger early refresh
  refreshBufferSeconds: 60,

  // Force refresh after this many seconds (non-JWT tokens or fallback)
  maxTokenAgeSeconds: 1800,

  // ----- Host targeting -----
  // Only inject tokens into requests to these hosts (empty = all in-scope)
  // Supports wildcard: '*.example.com'
  targetHosts: [],

  // ----- Path exclusions (avoid infinite auth loops) -----
  // Requests to these path prefixes are never modified.
  // The login and refresh URL paths are auto-added at runtime.
  excludePaths: [
    '/api/auth/login',
    '/api/auth/refresh',
    '/api/auth/token',
    '/oauth/token',
    '/login',
    '/health',
    '/healthz',
  ],

  // ----- CSRF companion token (optional) -----
  // If the login response includes a CSRF token alongside the auth token,
  // extract it and inject it as a header on every request.
  csrfTokenJsonPath: '',        // e.g. 'csrf_token'
  csrfHeaderName: 'X-CSRF-Token',
};

// ================================================================
//  AUTO-DERIVE EXCLUDED PATHS from login/refresh URLs
// ================================================================
const _resolvedExcludes = (() => {
  const extras = [];
  try { extras.push(new URL(CONFIG.loginUrl).pathname); } catch {}
  if (CONFIG.refreshUrl) {
    try { extras.push(new URL(CONFIG.refreshUrl).pathname); } catch {}
  }
  return [...new Set([...CONFIG.excludePaths, ...extras])];
})();

// ================================================================
//  TOKEN CACHE — persists within the Caido session
// ================================================================
let cachedToken = null;
let cachedRefreshToken = null;
let cachedCsrfToken = null;
let tokenObtainedAt = 0;
let jwtExpiresAt = 0; // 0 = unknown or not a JWT
let refreshInProgress = null; // Promise to deduplicate concurrent refreshes
let lastFetchReachedServer = false; // true when login endpoint responded (even with error)

// ================================================================
//  HELPERS
// ================================================================

/**
 * Base64url decode (no padding required).
 */
function b64uDecode(str) {
  try {
    const padded = str.replace(/-/g, '+').replace(/_/g, '/');
    const pad = padded.length % 4;
    const b64 = pad ? padded + '='.repeat(4 - pad) : padded;
    return atob(b64);
  } catch {
    return null;
  }
}

/**
 * Extract the exp claim from a JWT. Returns epoch seconds or 0.
 */
function parseJwtExpiry(token) {
  if (!token) return 0;
  const parts = token.split('.');
  if (parts.length !== 3) return 0;
  const json = b64uDecode(parts[1]);
  if (!json) return 0;
  try {
    const payload = JSON.parse(json);
    return typeof payload.exp === 'number' ? payload.exp : 0;
  } catch {
    return 0;
  }
}

/**
 * Traverse a nested object by dot-notation path.
 * getNestedValue({data:{token:'abc'}}, 'data.token') → 'abc'
 */
function getNestedValue(obj, path) {
  return path.split('.').reduce(
    (o, k) => (o && o[k] !== undefined ? o[k] : undefined),
    obj
  );
}

/**
 * Check whether the cached token is expired or about to expire.
 */
function isTokenExpired() {
  if (!cachedToken) return true;
  const now = Math.floor(Date.now() / 1000);

  // JWT with exp claim — use it with buffer
  if (jwtExpiresAt > 0) {
    return now >= jwtExpiresAt - CONFIG.refreshBufferSeconds;
  }

  // Non-JWT — use max age timer
  if (tokenObtainedAt > 0) {
    return now >= tokenObtainedAt + CONFIG.maxTokenAgeSeconds;
  }

  return true;
}

/**
 * Check if a path should be excluded from token injection.
 */
function shouldSkipPath(path) {
  return _resolvedExcludes.some(p => path === p || path.startsWith(p + '/') || path.startsWith(p + '?'));
}

/**
 * Check if a host should be skipped based on targetHosts config.
 */
function shouldSkipHost(host) {
  if (!CONFIG.targetHosts || CONFIG.targetHosts.length === 0) return false;
  return !CONFIG.targetHosts.some(pattern => {
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1);
      return host === pattern.slice(2) || host.endsWith(suffix);
    }
    return host === pattern;
  });
}

/**
 * Perform the login or refresh request and cache the new token.
 * Uses a deduplication promise so concurrent requests don't all
 * try to refresh simultaneously.
 */
async function fetchNewToken() {
  // Deduplicate: if a refresh is already in progress, wait for it
  if (refreshInProgress) {
    await refreshInProgress;
    return cachedToken;
  }

  refreshInProgress = (async () => {
    try {
      await doFetchToken();
    } finally {
      refreshInProgress = null;
    }
  })();

  await refreshInProgress;
  return cachedToken;
}

async function doFetchToken() {
  // Guard: fetch() may not be available in older Caido versions
  if (typeof fetch === 'undefined') return;
  lastFetchReachedServer = false;

  const useRefresh = CONFIG.refreshUrl && cachedRefreshToken;
  const url = useRefresh ? CONFIG.refreshUrl : CONFIG.loginUrl;
  const method = useRefresh ? CONFIG.refreshMethod : CONFIG.loginMethod;
  const contentType = useRefresh ? CONFIG.refreshContentType : CONFIG.loginContentType;
  let body = useRefresh ? CONFIG.refreshBody : CONFIG.loginBody;

  // Substitute refresh token placeholder
  if (useRefresh && body && cachedRefreshToken) {
    body = body.replace('{{REFRESH_TOKEN}}', cachedRefreshToken);
  }

  const headers = { 'Content-Type': contentType, ...CONFIG.loginExtraHeaders };

  let resp;
  try {
    resp = await fetch(url, {
      method,
      headers,
      body: method !== 'GET' ? body : undefined,
      redirect: 'follow',
    });
  } catch (err) {
    // Network error — if we were trying refresh, fall back to login
    if (useRefresh) {
      cachedRefreshToken = null;
      return doFetchToken();
    }
    return;
  }

  lastFetchReachedServer = true;

  if (!resp.ok) {
    // Refresh failed (e.g. refresh token expired) — fall back to login
    if (useRefresh) {
      cachedRefreshToken = null;
      return doFetchToken();
    }
    return;
  }

  // Guard: HTML response likely means a redirect to a login page, not a token
  const respContentType = resp.headers.get('content-type') || '';
  if (!CONFIG.extractFromSetCookie && respContentType.includes('text/html')) {
    if (useRefresh) { cachedRefreshToken = null; return doFetchToken(); }
    return;
  }

  // --- Extract the token ---
  let newToken = null;
  let newRefreshToken = null;

  if (CONFIG.extractFromSetCookie) {
    // Handle multiple Set-Cookie headers
    let setCookieValues;
    if (typeof resp.headers.getAll === 'function') {
      setCookieValues = resp.headers.getAll('set-cookie');
    } else {
      setCookieValues = [];
      for (const [key, value] of resp.headers.entries()) {
        if (key.toLowerCase() === 'set-cookie') setCookieValues.push(value);
      }
      if (setCookieValues.length === 0) {
        const single = resp.headers.get('set-cookie');
        if (single) setCookieValues = [single];
      }
    }
    const setCookie = (setCookieValues || []).join('; ');
    const re = new RegExp(CONFIG.cookieName + '=([^;\\s]+)');
    const m = setCookie.match(re);
    if (m) newToken = m[1];
  } else {
    const text = await resp.text();
    try {
      const json = JSON.parse(text);
      newToken = getNestedValue(json, CONFIG.tokenJsonPath);
      if (CONFIG.refreshTokenJsonPath) {
        newRefreshToken = getNestedValue(json, CONFIG.refreshTokenJsonPath);
      }
      // Extract CSRF companion token if configured
      if (CONFIG.csrfTokenJsonPath) {
        const csrfVal = getNestedValue(json, CONFIG.csrfTokenJsonPath);
        if (csrfVal) cachedCsrfToken = String(csrfVal);
      }
    } catch {
      // Not JSON — use the whole body as the token (e.g. plain text token endpoint)
      const trimmed = text ? text.trim() : '';
      if (trimmed.length > 0 && trimmed.length < 4096 && !/<[a-z][\s\S]*>/i.test(trimmed)) {
        newToken = trimmed;
      }
    }
  }

  if (newToken) {
    cachedToken = String(newToken);
    tokenObtainedAt = Math.floor(Date.now() / 1000);
    jwtExpiresAt = parseJwtExpiry(cachedToken);
    if (newRefreshToken) {
      cachedRefreshToken = String(newRefreshToken);
    }
  }
}

// ================================================================
//  MAIN
// ================================================================
export async function run({ request, response }, sdk) {
  // NOTE: This is an on-intercept-request workflow — response does not exist.
  // Do NOT add `if (!response) return;` here; it would exit immediately.

  const host = request.getHost();
  const path = request.getPath();

  // Skip requests to non-target hosts
  if (shouldSkipHost(host)) return;

  // Skip auth endpoints to prevent infinite loop
  if (shouldSkipPath(path)) return;

  // Refresh the token if expired or missing
  if (isTokenExpired()) {
    await fetchNewToken();

    if (!cachedToken) {
      // Only report failure if we actually reached the login server.
      // Network errors (DNS failure, unreachable host) are silently skipped
      // since they usually mean the CONFIG hasn't been set up yet.
      if (!lastFetchReachedServer) return;

      // Token refresh failed — create a one-time finding to alert the tester
      const dedupeKey = `detect:hunt-auto-auth-renewal:${host}:login-failed`;

      await sdk.findings.create({
        title: 'DETECT: Auto Auth Renewal — Login Failed',
        description: [
          `Host: ${host}`,
          `Login URL: ${CONFIG.loginUrl}`,
          `Auth type: ${CONFIG.authType}`,
          '',
          'The workflow could not obtain a valid auth token.',
          'Check the CONFIG section in the workflow JavaScript node:',
          '  - loginUrl, loginMethod, loginBody',
          '  - tokenJsonPath or extractFromSetCookie',
          '  - Ensure the login endpoint is reachable',
        ].join('\n'),
        reporter: 'openhunt-detect',
        request,
        dedupeKey: dedupeKey,
      });
      return;
    }
  }

  // --- Inject the fresh token into the outgoing request ---
  switch (CONFIG.authType) {
    case 'bearer':
      request.setHeader('Authorization', `Bearer ${cachedToken}`);
      break;

    case 'cookie': {
      const existing = (request.getHeader('Cookie')?.[0] ?? '');
      const re = new RegExp(`(^|;\\s*)${CONFIG.cookieName}=[^;]*`);
      let updated;
      if (re.test(existing)) {
        // Replace existing cookie value
        updated = existing.replace(re, `$1${CONFIG.cookieName}=${cachedToken}`);
      } else {
        // Append new cookie
        updated = existing
          ? `${existing}; ${CONFIG.cookieName}=${cachedToken}`
          : `${CONFIG.cookieName}=${cachedToken}`;
      }
      request.setHeader('Cookie', updated);
      break;
    }

    case 'custom-header':
      request.setHeader(CONFIG.customHeaderName, cachedToken);
      break;
  }

  // Inject CSRF companion token if available
  if (CONFIG.csrfTokenJsonPath && cachedCsrfToken) {
    request.setHeader(CONFIG.csrfHeaderName, cachedCsrfToken);
  }
}
