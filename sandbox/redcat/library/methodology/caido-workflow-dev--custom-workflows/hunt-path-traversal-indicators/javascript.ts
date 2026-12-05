/**
 * OpenHunt Detection: Path Traversal Indicators
 * ID: hunt-path-traversal-indicators
 * Category: File Handling
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/directory-traversal/,
 *             ~/.claude/skills/client-side-path-traversal/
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

  const host = request.getHost();
  const path = request.getPath();
  const method = request.getMethod();
  const query = request.getQuery() ?? '';
  const reqBody = request.getBody()?.toText() ?? '';
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if (respBody.length > 500000) return;

  const findings = [];

  // --- Detection 1: Traversal payloads in request URL and query ---
  const fullUrl = path + (query ? '?' + query : '');
  // Decode query param values to catch double-encoded payloads (e.g. ..%252f → ..%2f → ../)
  let decodedFullUrl = fullUrl;
  try { decodedFullUrl = decodeURIComponent(fullUrl); } catch (e) {}
  let decodedReqBody = reqBody;
  try { decodedReqBody = decodeURIComponent(reqBody); } catch (e) {}
  const traversalPatterns = [
    { re: /\.\.[\/\\]/, name: 'raw ../ or ..\\' },
    { re: /%2e%2e(%2f|%5c)/i, name: 'URL-encoded traversal' },
    { re: /%252e%252e/i, name: 'double URL-encoded traversal' },
    { re: /%c0%ae|%c0%af/i, name: 'overlong UTF-8 traversal' },
    { re: /\.\.\;\//, name: 'semicolon path param traversal (Tomcat)' },
    { re: /\.{4,}(\/|\\)/, name: 'quadruple-dot traversal bypass' },
    { re: /%00/, name: 'null byte injection' },
  ];

  for (const { re, name } of traversalPatterns) {
    if (re.test(fullUrl) || re.test(decodedFullUrl) || re.test(reqBody) || re.test(decodedReqBody)) {
      const where = (re.test(fullUrl) || re.test(decodedFullUrl)) ? 'URL' : 'request body';
      findings.push({
        title: `DETECT: Path Traversal in Request (${name})`,
        detail: `Traversal payload detected in ${where}: ${name}\nStatus: ${code}`,
        confidence: code >= 200 && code < 300 ? 'High' : 'Medium',
      });
      break; // One traversal finding per request
    }
  }

  // --- Detection 2: File-accepting parameters in requests ---
  const fileParams = /[?&](file|path|doc|template|name|filename|page|include|resource|src|view|module|download|load|read|fetch|source|dir|folder|directory|filepath|document)=/i;
  if (fileParams.test('?' + query)) {
    const paramMatch = ('?' + query).match(fileParams);
    const paramName = paramMatch ? paramMatch[1] : 'unknown';

    // Check if the value looks like a file path
    const paramValueMatch = new RegExp(`[?&]${paramName}=([^&]+)`, 'i').exec('?' + query);
    const paramValue = paramValueMatch ? decodeURIComponent(paramValueMatch[1]) : '';

    if (paramValue && (/[\/\\]/.test(paramValue) || /\.\w{1,5}$/.test(paramValue) || /^(php|data|expect|zip|phar):\/\//i.test(paramValue))) {
      findings.push({
        title: 'DETECT: File-Accepting Parameter',
        detail: `Parameter "${paramName}" accepts file-like value: ${paramValue.substring(0, 80)}\nCandidate for path traversal / LFI testing`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 3: Filesystem access indicators in response ---
  if (code >= 200 && code < 600) {
    const fsIndicators = [
      // Unix /etc/passwd content
      { re: /root:x:0:0:/, name: '/etc/passwd content', sev: 'High' },
      { re: /daemon:x:[0-9]+:[0-9]+:/, name: '/etc/passwd content (daemon)', sev: 'High' },
      // Windows ini content
      { re: /\[boot loader\]/i, name: 'Windows boot.ini content', sev: 'High' },
      { re: /^\[extensions\]\s*$/m, name: 'Windows win.ini content', sev: 'High' },
      // File operation errors with paths
      { re: /Could not (load|read|open|find) file/i, name: 'file operation error', sev: 'Medium' },
      { re: /Unable to (access|read|open)/i, name: 'file access error', sev: 'Medium' },
      { re: /java\.io\.FileNotFoundException/i, name: 'Java FileNotFoundException', sev: 'Medium' },
      { re: /FileNotFoundError|PermissionError/i, name: 'Python file error', sev: 'Medium' },
      { re: /No such file or directory/i, name: 'OS file not found', sev: 'Low' },
      // Absolute path disclosure in errors
      { re: /(\/var\/www|\/srv\/|\/opt\/|\/home\/\w+|C:\\inetpub|C:\\Users|\/usr\/share)/i, name: 'absolute path disclosure', sev: 'Medium' },
      // .git/config content
      { re: /\[core\]\s*\n\s*repositoryformatversion/m, name: '.git/config content', sev: 'High' },
      // Private key headers
      { re: /-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, name: 'private key in response', sev: 'High' },
    ];

    for (const { re, name, sev } of fsIndicators) {
      if (re.test(respBody)) {
        findings.push({
          title: `DETECT: Filesystem Content in Response (${name})`,
          detail: `Response contains ${name}\nThis may indicate successful path traversal or LFI`,
          confidence: sev,
        });
        break; // One fs content finding per response
      }
    }
  }

  // --- Detection 4: Directory listing patterns ---
  if (code === 200 && respContentType.includes('text/html')) {
    const dirListingPatterns = [
      /Index of \//i,
      /<title>Directory listing for/i,
      /Parent Directory<\/a>/i,
      /<h1>Directory Listing<\/h1>/i,
    ];
    for (const re of dirListingPatterns) {
      if (re.test(respBody)) {
        findings.push({
          title: 'DETECT: Directory Listing Enabled',
          detail: 'Response contains directory listing HTML\nMay expose sensitive files and directory structure',
          confidence: 'Medium',
        });
        break;
      }
    }
  }

  // --- Detection 5: Client-side path traversal surface (expanded) ---
  // Inspired by Doyensec CSPTBurpExtension — covers template literals, string
  // concatenation, jQuery, location-based sources, and URL construction patterns
  if (respContentType.includes('javascript') || respContentType.includes('text/html')) {
    const bodySlice = respBody.substring(0, 200000); // Limit JS scanning

    const csptPatterns = [
      // Template literal interpolation in fetch/XHR/axios
      { re: /fetch\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/, name: 'fetch() with template literal path' },
      { re: /axios\.(get|post|put|delete|patch|request)\s*\(\s*`[^`]*\$\{/, name: 'axios with template literal path' },
      { re: /\$http\.(get|post|put|delete|patch)\s*\(\s*`[^`]*\$\{/, name: 'Angular $http with template literal path' },
      { re: /\.open\s*\(\s*["'][A-Z]+["']\s*,\s*`[^`]*\$\{/, name: 'XHR .open() with template literal path' },
      // String concatenation in fetch/XHR calls
      { re: /fetch\s*\(\s*["'][^"']*["']\s*\+\s*\w+/, name: 'fetch() with string concatenation' },
      { re: /axios\.(get|post|put|delete|patch)\s*\(\s*["'][^"']*["']\s*\+\s*\w+/, name: 'axios with string concatenation' },
      { re: /\.open\s*\(\s*["'][A-Z]+["']\s*,\s*["'][^"']*["']\s*\+\s*\w+/, name: 'XHR .open() with string concatenation' },
      // jQuery AJAX with dynamic URL
      { re: /\$\.(ajax|get|post)\s*\(\s*["'][^"']*["']\s*\+\s*\w+/, name: 'jQuery $.ajax/get/post with dynamic URL' },
      { re: /\$\.(ajax|get|post)\s*\(\s*`[^`]*\$\{/, name: 'jQuery $.ajax/get/post with template literal' },
      { re: /\$\.ajax\s*\(\s*\{[^}]*url\s*:\s*["'][^"']*["']\s*\+\s*\w+/, name: 'jQuery $.ajax with concatenated url property' },
      // Location-based sources flowing into API calls (common CSPT source per Doyensec)
      { re: /(?:window\.)?location\.(hash|search|pathname|href)\s*[^;]*fetch\s*\(/, name: 'location property flows into fetch()' },
      { re: /(?:URLSearchParams|searchParams)\s*[^;]*\.get\s*\([^)]+\)[^;]*fetch\s*\(/, name: 'URLSearchParams value flows into fetch()' },
      { re: /fetch\s*\([^)]*(?:window\.)?location\.(hash|search|pathname)/, name: 'fetch() uses location property directly' },
      { re: /fetch\s*\([^)]*(?:URLSearchParams|searchParams)[^)]*\.get\s*\(/, name: 'fetch() uses URLSearchParams.get() directly' },
      // URL construction with variable path segments
      { re: /new\s+URL\s*\([^)]*\+\s*\w+/, name: 'new URL() with concatenated path' },
      { re: /new\s+URL\s*\(\s*`[^`]*\$\{/, name: 'new URL() with template literal' },
      // Path segment built from document/window properties
      { re: /(?:document\.URL|document\.documentURI|document\.baseURI)\s*[^;]*fetch\s*\(/, name: 'document URL property flows into fetch()' },
    ];

    for (const { re, name } of csptPatterns) {
      const m = bodySlice.match(re);
      if (m) {
        findings.push({
          title: 'DETECT: Client-Side Path Traversal Surface',
          detail: `JavaScript contains dynamic path construction in API call (${name}):\n${m[0].substring(0, 120)}\nMay be exploitable via CSPT if user input flows into path segment`,
          confidence: 'Low',
        });
        break;
      }
    }
  }

  // --- Detection 5b: Query parameter value reflected in URL path (CSPT source→sink) ---
  // Port of Doyensec CSPTBurpExtension core logic: checks if any query parameter
  // value from the current request also appears as a path segment, indicating the
  // server or client-side code is using the param value to construct resource paths
  if (query) {
    const params = new URLSearchParams(query);
    const pathSegments = path.split('/').filter(s => s.length > 0);

    for (const [paramName, paramValue] of params.entries()) {
      if (paramValue.length < 3) continue; // Skip trivially short values
      const valueLower = paramValue.toLowerCase();

      for (const segment of pathSegments) {
        if (segment.toLowerCase() === valueLower) {
          findings.push({
            title: 'DETECT: Query Param Reflected in URL Path (CSPT)',
            detail: `Parameter "${paramName}" value "${paramValue}" is reflected as path segment "/${segment}/"\nThis is a classic CSPT pattern — the parameter value controls an API path segment\nTest: inject ../../../etc/passwd or traverse to a different API endpoint`,
            confidence: 'Medium',
          });
          break;
        }
      }
    }
  }

  // --- Detection 5c: Response contains API URLs with query param values in path ---
  // Detects when API responses return URLs/paths that embed the request's query
  // parameter values, suggesting server-side path construction from user input
  if (query && code >= 200 && code < 400 && respBody.length > 0) {
    const params = new URLSearchParams(query);
    const apiUrlPattern = /(?:["'])(\/api\/[^"'\s]{5,}|\/v[0-9]+\/[^"'\s]{5,}|https?:\/\/[^"'\s]{10,})/g;
    let apiMatch;
    let foundReflection = false;

    while ((apiMatch = apiUrlPattern.exec(respBody)) !== null && !foundReflection) {
      const apiUrl = apiMatch[1];
      const apiSegments = apiUrl.split('/').filter(s => s.length > 0);

      for (const [paramName, paramValue] of params.entries()) {
        if (paramValue.length < 3) continue;
        const valueLower = paramValue.toLowerCase();

        for (const seg of apiSegments) {
          if (seg.toLowerCase() === valueLower) {
            findings.push({
              title: 'DETECT: Response API URL Reflects Query Param (CSPT)',
              detail: `Response contains API URL with param "${paramName}" value "${paramValue}" embedded in path:\n${apiUrl.substring(0, 120)}\nIndicates server constructs API paths from user input — test path traversal on this parameter`,
              confidence: 'Medium',
            });
            foundReflection = true;
            break;
          }
        }
        if (foundReflection) break;
      }
    }
  }

  // --- Detection 6: Tomcat/middleware path traversal bypass indicators ---
  const bypassPaths = [
    /\/\.\.\;\//, // ..;/ Tomcat path param
    /\/\.\.\//, // explicit ../ in URL
    /\/(S\([^)]+\))\//, // ASP.NET cookieless session
    /\/[a-z]{2}-[A-Z]{2}\/\/\//, // locale prefix double slash
  ];
  for (const re of bypassPaths) {
    if (re.test(path) && code >= 200 && code < 400) {
      findings.push({
        title: 'DETECT: Path Traversal Bypass Pattern in URL',
        detail: `URL contains known traversal bypass pattern\nPath: ${path.substring(0, 100)}\nStatus ${code} suggests bypass may have succeeded`,
        confidence: code < 300 ? 'High' : 'Medium',
      });
      break;
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-path-traversal:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Confirm traversal with known file reads (/etc/passwd, win.ini), test encoding bypasses\nSkill: ~/.claude/skills/directory-traversal/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
