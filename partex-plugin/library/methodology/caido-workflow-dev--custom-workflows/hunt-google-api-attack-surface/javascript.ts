/**
 * OpenHunt Detection: Google API Attack Surface Mapper
 * ID: hunt-google-api-attack-surface
 * Category: Cloud & Infrastructure
 * Colour: #3b82f6
 * Dedup: per-host-path-slug (multi-finding)
 * Skill refs: skills/google-api-authentication/, skills/google-discovery-documents/
 * Community overlap: hunt-api-key-detector (complements — that workflow surfaces leaked API keys generally; this maps the auth-primitive landscape per Google host)
 *
 * Inventories Google API authentication primitives observed in traffic:
 *   - X-Goog-Api-Key headers and ?key=AIza... query params
 *   - SAPISIDHASH / SAPISID1PHASH / SAPISID3PHASH Authorization headers
 *   - ya29.* OAuth bearer tokens
 *   - X-Goog-Spatula Android attestation headers
 *   - Internal Google hosts (clients6.google.com, sandbox.googleapis.com, *-pa.googleapis.com)
 *   - WWW-Authenticate scope leakage in 401/403 responses
 *
 * Each primitive observed becomes a separate finding so the agent can map
 * the auth chain per host before probing the discovery document.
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

  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());
  const host = request.getHost();
  const path = request.getPath();
  const method = request.getMethod();
  const query = request.getQuery() ?? '';

  // Only fire on Google-owned hosts to keep noise low
  const isGoogleHost = /\.(googleapis|google|youtube|gmail|android|chromium|withgoogle|googleusercontent|clients6\.google)\.com$/i.test(host)
    || /\.googleadservices\.com$/i.test(host)
    || /\.doubleclick\.net$/i.test(host);
  if (!isGoogleHost) return;

  const findings = [];

  // --- 1. X-Goog-Api-Key header ---
  const apiKeyHeader = (reqHeaders['x-goog-api-key']?.[0] ?? '').trim();
  if (apiKeyHeader && /^AIza[0-9A-Za-z_-]{35}/.test(apiKeyHeader)) {
    const masked = apiKeyHeader.substring(0, 14) + '...' + apiKeyHeader.substring(apiKeyHeader.length - 4);
    findings.push({
      title: 'DETECT: Google API Key in X-Goog-Api-Key Header',
      slug: 'apikey-header',
      detail: `Key in use: ${masked}\nProject is bound to this AIza* key. Fetch the discovery document: GET https://${host}/$discovery/rest with this key to enumerate the full method surface.\nNext: pivot to https://${host.replace('.googleapis.com', '.clients6.google.com')} and https://${host.replace('.googleapis.com', '.sandbox.googleapis.com')} with the same key — sibling hosts often expose more methods.`,
      confidence: 'High',
    });
  }

  // --- 2. ?key=AIza... query param ---
  const queryKeyMatch = query.match(/[?&]key=(AIza[0-9A-Za-z_-]{35})/);
  if (queryKeyMatch) {
    const keyVal = queryKeyMatch[1];
    const masked = keyVal.substring(0, 14) + '...' + keyVal.substring(keyVal.length - 4);
    findings.push({
      title: 'DETECT: Google API Key in Query String',
      slug: 'apikey-query',
      detail: `Key in use: ${masked}\nPassed as ?key=AIza... query param. Same project binding as the X-Goog-Api-Key header form.`,
      confidence: 'High',
    });
  }

  // --- 3. SAPISIDHASH (and 1P / 3P / OriginalAccount variants) ---
  const authHeader = reqHeaders['authorization']?.[0] ?? '';
  if (/SAPISID(?:1P|3P)?HASH\s/i.test(authHeader)) {
    const variants = [];
    if (/SAPISIDHASH\s/i.test(authHeader)) variants.push('SAPISIDHASH');
    if (/SAPISID1PHASH\s/i.test(authHeader)) variants.push('SAPISID1PHASH');
    if (/SAPISID3PHASH\s/i.test(authHeader)) variants.push('SAPISID3PHASH');
    const hasOriginalAccount = /OriginalAccountId=/i.test(authHeader);

    findings.push({
      title: 'DETECT: Google SAPISIDHASH Web Auth',
      slug: 'sapisidhash-auth',
      detail: `Authorization: SAPISIDHASH variants observed: ${variants.join(', ')}${hasOriginalAccount ? ' (OriginalAccountId tagged — multi-account context)' : ''}\nThis is first-party Google web auth — the request can be replayed verbatim with the user's cookies + this header.\nThe Authorization header is derived as: sha1(timestamp + " " + SAPISID_cookie + " " + origin)\nNext: combine with X-Goog-Api-Key + cookies to reach methods the JS does not call. See skills/google-api-authentication/references/web-auth-sapisidhash.md`,
      confidence: 'High',
    });
  }

  // --- 4. ya29.* Bearer Token ---
  if (/Bearer\s+ya29\./i.test(authHeader)) {
    findings.push({
      title: 'DETECT: Google ya29 Bearer Token in Use',
      slug: 'bearer-ya29',
      detail: `Authorization: Bearer ya29.* — short-lived OAuth access token (typically Android-fronted or third-party OAuth).\nValidate scopes via: GET https://oauth2.googleapis.com/tokeninfo?access_token=<token>\nIf the request returns 403, parse the Www-Authenticate response header for the required scope list and re-mint with broader scopes.\nSee skills/google-api-authentication/references/android-bearer-token-generation.md`,
      confidence: 'High',
    });
  }

  // Also catch refresh tokens (1//*) — rare but high-signal
  if (/Bearer\s+1\/\//i.test(authHeader)) {
    findings.push({
      title: 'DETECT: Google Refresh Token Leaked in Authorization Header',
      slug: 'bearer-refresh',
      detail: `Authorization: Bearer 1//* — this is a REFRESH token, not a short-lived access token.\nRefresh tokens should never appear in client-bound Authorization headers; presence indicates a misconfiguration that may be reportable on its own.`,
      confidence: 'High',
    });
  }

  // --- 5. X-Goog-Spatula Android attestation ---
  const spatula = (reqHeaders['x-goog-spatula']?.[0] ?? '').trim();
  if (spatula.length > 20) {
    const preview = spatula.substring(0, 24) + '...(' + spatula.length + ' bytes total)';
    findings.push({
      title: 'DETECT: Google X-Goog-Spatula Android Attestation',
      slug: 'spatula-header',
      detail: `X-Goog-Spatula present: ${preview}\nThis is base64-encoded protobuf attestation: { package_name, sha1(signing_cert), droidguard_token }.\nThe DroidGuard field is widely UNENFORCED server-side — package name and SHA1 are forgeable to impersonate other Google Android apps.\nDecode with: scripts/spatula-decode.py "<value>" (in skills/google-api-authentication/scripts/).\nNext: try forging with the package and SHA1 of more privileged Google apps (com.google.android.gms, com.google.android.youtube). See skills/google-api-authentication/references/x-goog-spatula-impersonation.md`,
      confidence: 'High',
    });
  }

  // --- 6. Internal Google host classification ---
  if (/\.clients6\.google\.com$/i.test(host)) {
    findings.push({
      title: 'DETECT: Google clients6.google.com Internal Host',
      slug: 'host-clients6',
      detail: `${host} is a first-party Google internal API frontend.\nDiscovery documents on these hosts often expose far more methods than the public *.googleapis.com counterpart (the realtimesupport example: 93 methods vs 14 used by JS).\nFetch: GET https://${host}/$discovery/rest with X-Goog-Api-Key.\nReplay any captured request with cookies + SAPISIDHASH for full reach.\nSee skills/google-discovery-documents/`,
      confidence: 'High',
    });
  } else if (/\.sandbox\.googleapis\.com$/i.test(host)) {
    findings.push({
      title: 'DETECT: Google sandbox.googleapis.com Staging Host',
      slug: 'host-sandbox',
      detail: `${host} is a staging / pre-production Google API host.\nSandbox hosts often have broader visibility labels enabled and looser validation than production.\nFetch the discovery document and diff against the production *.googleapis.com sibling.\nSee skills/google-discovery-documents/references/private-vs-public-discovery-documents.md`,
      confidence: 'High',
    });
  } else if (/-pa\.googleapis\.com$/i.test(host) || /-android\.googleapis\.com$/i.test(host)) {
    findings.push({
      title: 'DETECT: Google -pa / -android Internal Host',
      slug: 'host-pa-android',
      detail: `${host} is an internal Google API host (Policy/Admin or Android-only variant).\nThese hosts are typically Android-fronted; check for X-Goog-Spatula attestation in calls.\nDiscovery may require Spatula attestation; forge with publicly-known package + signature SHA1 if denied without it.\nSee skills/google-api-authentication/references/x-goog-spatula-impersonation.md`,
      confidence: 'Medium',
    });
  }

  // --- 7. WWW-Authenticate scope leakage in 401/403 responses ---
  const wwwAuth = respHeaders['www-authenticate']?.[0] ?? '';
  if (/insufficient_scope/i.test(wwwAuth) || /realm="https:\/\/accounts\.google\.com\/"/i.test(wwwAuth)) {
    const scopeMatch = wwwAuth.match(/scope="([^"]+)"/i);
    findings.push({
      title: 'DETECT: Google WWW-Authenticate Scope Leak',
      slug: 'wwwauth-scope-leak',
      detail: `Response leaks required OAuth scopes: ${scopeMatch ? scopeMatch[1] : '(scope= field not parsed; full header: ' + wwwAuth.substring(0, 200) + ')'}\nMint a new ya29 bearer with these scopes via android.googleapis.com/auth (refresh-token + service=oauth2:<scopes>) and replay.\nSee skills/google-api-authentication/references/android-bearer-token-generation.md`,
      confidence: 'High',
    });
  }

  // --- Create findings with dedup ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-google-api-attack-surface:${host}:${path}:${f.slug}`;
    const exists = await sdk.findings.exists({ dedupeKey });
    if (exists) continue;

    await sdk.findings.create({
      title: f.title,
      description: [
        `Host: ${host}`,
        `Path: ${path}`,
        `Method: ${method}`,
        `Confidence: ${f.confidence}`,
        f.detail,
        `Skill: ~/.claude/skills/google-api-authentication/`,
      ].join('\n'),
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
