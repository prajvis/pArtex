/**
 * OpenHunt Detection: LDAP Injection Indicators
 * ID: hunt-ldap-injection-indicators
 * Category: Injection
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/ldap-injection/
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
  const method = request.getMethod();
  const query = request.getQuery() ?? '';
  const reqBody = request.getBody()?.toText() ?? '';
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  // Skip binary content types
  if (
    respContentType.includes('image/') ||
    respContentType.includes('audio/') ||
    respContentType.includes('video/') ||
    respContentType.includes('font/')
  ) return;

  const findings = [];

  // --- Detection 1: LDAP error strings in response body ---
  const ldapErrors = [
    { re: /invalid filter/i, name: 'invalid filter' },
    { re: /bad search filter/i, name: 'bad search filter' },
    { re: /Invalid LDAP filter/i, name: 'Invalid LDAP filter' },
    { re: /LDAP server down/i, name: 'LDAP server down' },
    { re: /LDAP_OPERATIONS_ERROR/i, name: 'LDAP_OPERATIONS_ERROR' },
    { re: /LDAP_FILTER_ERROR/i, name: 'LDAP_FILTER_ERROR' },
    { re: /LDAP_INVALID_SYNTAX/i, name: 'LDAP_INVALID_SYNTAX' },
    { re: /Invalid DN syntax/i, name: 'Invalid DN syntax' },
    { re: /LDAP_INVALID_DN_SYNTAX/i, name: 'LDAP_INVALID_DN_SYNTAX' },
    { re: /javax\.naming\.InvalidNameException/i, name: 'javax.naming.InvalidNameException' },
    { re: /javax\.naming\.NamingException/i, name: 'javax.naming.NamingException' },
    { re: /javax\.naming\.directory\.InvalidSearchFilterException/i, name: 'javax.naming.directory.InvalidSearchFilterException' },
    { re: /javax\.naming\.CommunicationException/i, name: 'javax.naming.CommunicationException' },
    { re: /ldap_bind\s*\(/i, name: 'ldap_bind() call exposed' },
    { re: /ldap_search_ext?\s*\(/i, name: 'ldap_search() call exposed' },
  ];

  for (const { re, name } of ldapErrors) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: LDAP Error in Response (${name})`,
        detail: `Response contains LDAP error string: ${name}\nThis confirms LDAP query processing is leaking errors to the client\nTest with LDAP injection payloads: *)(uid=*))(|(uid=*\nTest filter bypass: admin)(&)\nTest blind injection via response differences`,
        confidence: 'High',
        slug: 'LDAPError',
      });
      break;
    }
  }

  // --- Detection 2: LDAP protocol terms in response (information disclosure) ---
  if (findings.length === 0) {
    const ldapProtoPatterns = [
      { re: /SearchRequest/i, name: 'SearchRequest' },
      { re: /SearchResultEntry/i, name: 'SearchResultEntry' },
    ];

    for (const { re, name } of ldapProtoPatterns) {
      if (re.test(respBody)) {
        findings.push({
          title: `DETECT: LDAP Protocol Term in Response (${name})`,
          detail: `Response contains LDAP protocol term: ${name}\nMay indicate raw LDAP responses being passed through to client\nTest for LDAP injection to extract directory entries`,
          confidence: 'Medium',
          slug: 'LDAPProto',
        });
        break;
      }
    }
  }

  // --- Detection 3: "size limit exceeded" with LDAP context ---
  if (/size limit exceeded/i.test(respBody) && /ldap/i.test(respBody)) {
    findings.push({
      title: 'DETECT: LDAP Size Limit Exceeded Error',
      detail: 'Response contains "size limit exceeded" alongside LDAP references\nIndicates LDAP query is returning directory entries — injection may enumerate results\nTest with: *)(|(cn=*) to broaden result sets',
      confidence: 'High',
      slug: 'LDAPSizeLimit',
    });
  }

  // --- Detection 4: "protocol error" with LDAP context ---
  if (/protocol error/i.test(respBody) && /ldap/i.test(respBody)) {
    findings.push({
      title: 'DETECT: LDAP Protocol Error in Response',
      detail: 'Response contains "protocol error" alongside LDAP references\nMay indicate malformed LDAP filter reaching the server\nTest with unbalanced parentheses and wildcard injection',
      confidence: 'High',
      slug: 'LDAPProtoError',
    });
  }

  // --- Detection 5: LDAP surface via request parameter names ---
  const ldapParamNames = [
    'username', 'user', 'uid', 'dn', 'cn', 'filter', 'search',
    'group', 'member', 'ou', 'dc', 'ldap', 'base', 'scope', 'attrs',
  ];

  // Parse query params and body params
  const allParamPairs = [];

  // Query string params
  for (const pair of query.split('&')) {
    const eqIdx = pair.indexOf('=');
    if (eqIdx !== -1) {
      allParamPairs.push({
        name: decodeURIComponent(pair.substring(0, eqIdx)).toLowerCase(),
        value: decodeURIComponent(pair.substring(eqIdx + 1)),
      });
    }
  }

  // Form-encoded body params
  if (reqContentType.includes('application/x-www-form-urlencoded')) {
    for (const pair of reqBody.split('&')) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx !== -1) {
        allParamPairs.push({
          name: decodeURIComponent(pair.substring(0, eqIdx)).toLowerCase(),
          value: decodeURIComponent(pair.substring(eqIdx + 1)),
        });
      }
    }
  }

  // LDAP filter injection characters in parameter values
  const ldapInjectionChars = /[*)(|&]/;

  for (const { name: paramName, value: paramValue } of allParamPairs) {
    const isLdapParam = ldapParamNames.includes(paramName);
    const hasInjectionChars = ldapInjectionChars.test(paramValue);

    if (isLdapParam && hasInjectionChars) {
      findings.push({
        title: `DETECT: LDAP Injection Characters in Parameter (${paramName})`,
        detail: `Parameter "${paramName}" contains LDAP filter injection characters: ${paramValue.substring(0, 80)}\nResponse status: ${code}\nTest with: *)(uid=*))(|(uid=*\nTest authentication bypass: admin)(&)(password=*\nBlind injection via response differences or timing`,
        confidence: 'High',
        slug: `LDAPParam${paramName}`,
      });
      break;
    }
  }

  // --- Detection 6: LDAP path indicators ---
  if (/\/(ldap|directory|lookup)\b/i.test(path)) {
    findings.push({
      title: `DETECT: LDAP-Related Endpoint Path (${path})`,
      detail: `Request path suggests LDAP or directory service integration: ${path}\nTest parameters for LDAP injection with filter metacharacters: * ) ( | &\nTest: username=*)(uid=*))(|(uid=*\nTest for anonymous bind and enumeration`,
      confidence: 'Low',
      slug: 'LDAPPath',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-ldap-injection-indicators:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nSkill: ~/.claude/skills/ldap-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
