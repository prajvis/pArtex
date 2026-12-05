/**
 * OpenHunt Detection: JWT Weakness Analyzer
 * ID: hunt-jwt-weakness-analyzer
 * Category: Authentication
 * Colour: #a855f7
 * Dedup: per-host-path-slug
 * Skill refs: ~/.claude/skills/json-web-token/
 * Community overlap: none (no community workflows analyze JWT structure)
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
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());
  const respBody = response.getBody()?.toText() ?? '';

  // Body size guard
  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // JWT regex: eyJ base64url header . base64url payload . optional signature
  // Two patterns: one with signature (\b terminated), one with empty signature (trailing dot)
  const jwtRe = /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.(?:[A-Za-z0-9_-]+\b|(?=[^A-Za-z0-9_-]|$))/g;

  // Collect JWTs from request headers, response headers, and response body
  const jwtSources = [];

  // Authorization: Bearer <jwt>
  const authHeader = reqHeaders['authorization']?.[0] ?? '';
  if (authHeader) {
    const m = authHeader.match(jwtRe);
    if (m) m.forEach(t => jwtSources.push({ token: t, source: 'Authorization header' }));
  }

  // Cookie header in request
  const cookieHeader = reqHeaders['cookie']?.[0] ?? '';
  if (cookieHeader) {
    const m = cookieHeader.match(jwtRe);
    if (m) m.forEach(t => jwtSources.push({ token: t, source: 'Cookie header' }));
  }

  // AWS ALB x-amzn-oidc-data header
  const albHeader = reqHeaders['x-amzn-oidc-data']?.[0] ?? respHeaders['x-amzn-oidc-data']?.[0] ?? '';
  if (albHeader) {
    const m = albHeader.match(jwtRe);
    if (m) m.forEach(t => jwtSources.push({ token: t, source: 'x-amzn-oidc-data header (AWS ALB)' }));
  }

  // Response Set-Cookie headers
  const setCookies = respHeaders['set-cookie'] ?? [];
  for (const sc of setCookies) {
    const m = sc.match(jwtRe);
    if (m) m.forEach(t => jwtSources.push({ token: t, source: 'Set-Cookie header' }));
  }

  // Response body (only if likely contains JWT)
  if (respBody.includes('eyJ')) {
    const m = respBody.match(jwtRe);
    if (m) {
      // Limit to first 5 to avoid noise
      const tokens = m.slice(0, 5);
      tokens.forEach(t => jwtSources.push({ token: t, source: 'Response body' }));
    }
  }

  // Deduplicate tokens
  const seen = new Set();
  const uniqueJwts = [];
  for (const entry of jwtSources) {
    if (!seen.has(entry.token)) {
      seen.add(entry.token);
      uniqueJwts.push(entry);
    }
  }

  // Base64url decode helper (no padding required)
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

  function safeParse(jsonStr) {
    try { return JSON.parse(jsonStr); } catch { return null; }
  }

  for (const { token, source } of uniqueJwts) {
    const parts = token.split('.');
    const headerJson = b64uDecode(parts[0]);
    const payloadJson = b64uDecode(parts[1]);
    const header = safeParse(headerJson);
    const payload = safeParse(payloadJson);

    if (!header) continue; // Not a real JWT

    const alg = (header.alg ?? '').toLowerCase();

    // --- Check 1: alg:none or missing alg ---
    if (alg === 'none' || alg === '' || !header.alg) {
      findings.push({
        slug: 'alg-none',
        title: 'DETECT: JWT Algorithm None',
        detail: `JWT with alg="${header.alg || 'missing'}" found in ${source}\nThis allows forging tokens without a signature\nToken header: ${headerJson}`,
      });
    }

    // --- Check 2: Empty signature (trailing dot pattern) ---
    if (parts[2] === '' || parts[2] === undefined) {
      findings.push({
        slug: 'empty-sig',
        title: 'DETECT: JWT Empty Signature',
        detail: `JWT with empty signature found in ${source}\nAlgorithm: ${header.alg || 'none'}\nEmpty signatures bypass verification if alg confusion is possible`,
      });
    }

    // --- Check 3: HS256 algorithm (potential confusion on RSA endpoints) ---
    if (alg === 'hs256') {
      findings.push({
        slug: 'hs256',
        title: 'DETECT: JWT Uses HS256',
        detail: `JWT uses HS256 symmetric signing in ${source}\nIf the server expects RS256, the public key can be used as HMAC secret (alg confusion attack)\nTest: change alg to HS256 and sign with the RS256 public key`,
      });
    }

    // --- Check 4: kid header with path traversal or injection ---
    if (header.kid) {
      const kidStr = String(header.kid);
      if (/\.\.\/|\/dev\/null|\/proc\/|\/etc\//i.test(kidStr)) {
        findings.push({
          slug: 'kid-traversal',
          title: 'DETECT: JWT kid Path Traversal',
          detail: `JWT kid header contains traversal pattern: "${kidStr}"\nSource: ${source}\nThis may allow signing with a known file as key material (e.g., /dev/null = empty key)`,
        });
      }
      // kid SQL injection indicators
      if (/('|union\s+select|--|;|\bor\b\s+\d|sleep\s*\()/i.test(kidStr)) {
        findings.push({
          slug: 'kid-sqli',
          title: 'DETECT: JWT kid SQL Injection Pattern',
          detail: `JWT kid header contains SQL injection pattern: "${kidStr}"\nSource: ${source}\nIf kid is used in a database query, SQL injection can retrieve or set arbitrary signing keys`,
        });
      }
    }

    // --- Check 5: jku URL in header ---
    if (header.jku) {
      findings.push({
        slug: 'jku-url',
        title: 'DETECT: JWT jku Header Present',
        detail: `JWT contains jku (JWK Set URL): ${header.jku}\nSource: ${source}\nIf the server fetches keys from this URL, replace with attacker-controlled URL to forge tokens`,
      });
    }

    // --- Check 6: jwk embedded key in header ---
    if (header.jwk) {
      findings.push({
        slug: 'jwk-embedded',
        title: 'DETECT: JWT Embedded JWK Key',
        detail: `JWT header contains embedded jwk key\nSource: ${source}\nSelf-signed JWT — inject your own key pair to forge tokens`,
      });
    }

    // --- Check 7: Java ECDSA blank signature (CVE-2022-21449) ---
    if ((alg === 'es256' || alg === 'es384' || alg === 'es512') && parts[2] === '') {
      findings.push({
        slug: 'ecdsa-blank',
        title: 'DETECT: JWT ECDSA Blank Signature (CVE-2022-21449)',
        detail: `ECDSA JWT with blank signature in ${source}\nJava versions < 15.0.3/17.0.3/18.0.1 accept blank ECDSA signatures\nCVE-2022-21449: Psychic Signatures vulnerability`,
      });
    }

    if (!payload) continue;

    // --- Check 8: Missing exp claim ---
    if (payload.exp === undefined) {
      findings.push({
        slug: 'no-exp',
        title: 'DETECT: JWT Missing Expiration',
        detail: `JWT has no exp claim in ${source}\nTokens without expiration never expire — stolen tokens remain valid indefinitely`,
      });
    }

    // --- Check 9: PII and sensitive data in claims ---
    const sensitiveFields = ['email', 'password', 'secret', 'ssn', 'credit_card', 'phone'];
    const foundSensitive = [];
    for (const field of sensitiveFields) {
      if (payload[field] !== undefined) {
        foundSensitive.push(`${field}=${JSON.stringify(payload[field])}`);
      }
    }
    if (foundSensitive.length > 0) {
      findings.push({
        slug: 'pii-claims',
        title: 'DETECT: JWT Contains Sensitive Claims',
        detail: `JWT in ${source} contains sensitive data in plaintext claims:\n${foundSensitive.join(', ')}\nJWT payloads are base64-encoded, not encrypted — data is visible to anyone with the token`,
      });
    }

    // --- Check 10: Privilege indicators in claims ---
    const privFields = ['role', 'roles', 'isAdmin', 'is_admin', 'admin', 'scope', 'permissions', 'groups'];
    const foundPriv = [];
    for (const field of privFields) {
      if (payload[field] !== undefined) {
        foundPriv.push(`${field}=${JSON.stringify(payload[field])}`);
      }
    }
    if (foundPriv.length > 0) {
      findings.push({
        slug: 'priv-claims',
        title: 'DETECT: JWT Privilege Claims',
        detail: `JWT in ${source} contains authorization claims:\n${foundPriv.join(', ')}\nTest: modify these claims and re-sign (if key is weak or alg confusion is possible) for privilege escalation`,
      });
    }

    // --- Check 11: UUIDv1 in sub claim (predictable) ---
    if (payload.sub && typeof payload.sub === 'string') {
      const uuidV1Re = /^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
      if (uuidV1Re.test(payload.sub)) {
        findings.push({
          slug: 'uuidv1-sub',
          title: 'DETECT: JWT UUIDv1 Subject',
          detail: `JWT sub claim uses UUIDv1: ${payload.sub}\nSource: ${source}\nUUIDv1 encodes timestamp and MAC address — predictable and leaks host info`,
        });
      }
    }

    // --- Check 12: Known weak secrets (detect by claims pattern) ---
    if (payloadJson) {
      // ASP.NET Boilerplate default key pattern
      if (payloadJson.includes('AbpSession') || payloadJson.includes('http://www.aspnetboilerplate.com')) {
        findings.push({
          slug: 'aspnet-boilerplate',
          title: 'DETECT: JWT ASP.NET Boilerplate Pattern',
          detail: `JWT claims match ASP.NET Boilerplate pattern in ${source}\nDefault signing key may be: <ProjectName>_C421AAEE0D114E9C\nTest: brute-force the HMAC secret with known defaults`,
        });
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-jwt-weakness-analyzer:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\n${f.detail}\nSkill: ~/.claude/skills/json-web-token/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
