/**
 * OpenHunt Detection: Admin Interface Detector
 * ID: hunt-admin-interface-detector
 * Category: Access Control
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/broken-access-control/
 * Community overlap: gap-sus-params (complements — this focuses on admin paths and privilege fields rather than generic suspicious parameters)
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
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const query = request.getQuery();

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip binary content types
  const binaryTypes = ['image/', 'font/', 'audio/', 'video/', 'application/octet-stream', 'application/zip', 'application/pdf'];
  if (binaryTypes.some(t => contentType.includes(t))) return;

  const respBody = response.getBody()?.toText() ?? '';
  const findings = [];
  const pathLower = path.toLowerCase();

  // --- Detection 1: Admin path segments ---
  const adminPaths = [
    '/admin', '/administrator', '/management', '/manager', '/console',
    '/dashboard', '/control', '/panel', '/backstage', '/staff',
    '/backoffice', '/sysadmin', '/wp-admin', '/wp-login',
    '/phpmyadmin', '/adminer', '/cpanel'
  ];

  const adminPathRegex = new RegExp(
    `(^|/)(?:${adminPaths.map(p => p.slice(1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})(/|$|\\?)`,
    'i'
  );

  if (adminPathRegex.test(path)) {
    if (code >= 200 && code < 400) {
      findings.push({
        title: `DETECT: Admin Interface Path (${code})`,
        detail: `Admin path accessible: ${path}\nResponse code: ${code}\nAccessible admin interfaces may allow unauthorized configuration changes, user management, or data access`,
        confidence: 'High',
      });
    } else if (code === 405) {
      findings.push({
        title: 'DETECT: Admin Endpoint Exists (405)',
        detail: `Admin path returned 405 Method Not Allowed: ${path}\nThe endpoint exists but rejects this HTTP method — try alternative methods (GET, POST, PUT, OPTIONS)`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 2: Spring Boot Actuator ---
  const actuatorRegex = /^\/actuator(\/|$)/i;
  if (actuatorRegex.test(path) && code >= 200 && code < 300) {
    findings.push({
      title: 'DETECT: Spring Boot Actuator Accessible',
      detail: `Actuator endpoint: ${path}\nHigh-value sub-endpoints: /actuator/env (credentials), /actuator/heapdump (memory dump), /actuator/configprops (config with passwords), /actuator/mappings (all routes)\nEnumerate all actuator endpoints for sensitive data`,
      confidence: 'High',
    });
  }

  // --- Detection 3: ServiceNow admin interface ---
  if (pathLower.includes('xmlhttp.do') && query && query.includes('sysparm_processor')) {
    findings.push({
      title: 'DETECT: ServiceNow Processor Endpoint',
      detail: `ServiceNow xmlhttp.do with sysparm_processor detected\nPath: ${path}\nQuery: ${query.substring(0, 300)}\nProcessor endpoints may allow direct record manipulation, ACL bypass, or server-side script execution`,
      confidence: 'Medium',
    });
  }

  // --- Detection 4: Joomla CVE-2023-23752 (unauthenticated config disclosure) ---
  if (/\/api\/index\.php\/v1\/config\/application/i.test(path) && code === 200) {
    findings.push({
      title: 'DETECT: Joomla Config Disclosure (CVE-2023-23752)',
      detail: `Joomla configuration endpoint returned 200: ${path}\nCVE-2023-23752 allows unauthenticated access to site configuration including database credentials\nCheck response body for dbtype, host, user, password, db fields`,
      confidence: 'High',
    });
  }

  // --- Detection 5: HTML title with admin keywords ---
  if (contentType.includes('text/html') && respBody.length > 0) {
    const titleMatch = respBody.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    if (titleMatch) {
      const title = titleMatch[1].trim().toLowerCase();
      const adminKeywords = ['admin', 'dashboard', 'control panel', 'management', 'administrator', 'back office', 'backoffice', 'cms', 'staff portal'];
      const matched = adminKeywords.find(kw => title.includes(kw));
      if (matched) {
        findings.push({
          title: `DETECT: Admin Interface Title ("${titleMatch[1].trim().substring(0, 60)}")`,
          detail: `HTML <title> contains admin keyword "${matched}"\nFull title: ${titleMatch[1].trim().substring(0, 200)}\nThis page is likely an administrative interface — check for authentication bypass or weak credentials`,
          confidence: 'Medium',
        });
      }
    }
  }

  // --- Detection 6: Privilege fields in JSON responses ---
  if (contentType.includes('json') && respBody.length > 0) {
    const privilegeFields = [
      'isAdmin', 'is_admin', 'is_superuser', 'is_staff',
      'userLevel', 'permissions', 'access_level'
    ];

    const foundFields = [];
    for (const field of privilegeFields) {
      // Match as JSON key: "field":
      const regex = new RegExp(`"${field}"\\s*:`, 'i');
      if (regex.test(respBody)) {
        foundFields.push(field);
      }
    }

    if (foundFields.length > 0) {
      findings.push({
        title: `DETECT: Privilege Fields in Response (${foundFields.length} field${foundFields.length > 1 ? 's' : ''})`,
        detail: `Privilege-related fields found in JSON response: ${foundFields.join(', ')}\nThese fields indicate role/permission data is exposed to the client\nTest: modify these values in requests to check for privilege escalation via mass assignment or parameter tampering`,
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-admin-interface:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Attempt to access the interface unauthenticated or with low-privilege credentials. Test for default credentials. Check for authentication bypass.\nSkill: ~/.claude/skills/broken-access-control/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
