/**
 * OpenHunt Detection: LFI / File Inclusion Response Patterns
 * ID: hunt-lfi-response-patterns
 * Category: File Handling
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/file-inclusion/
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
  // Skip binary content types
  if (respContentType.includes('image/') || respContentType.includes('audio/') || respContentType.includes('video/') || respContentType.includes('font/')) return;

  const findings = [];

  // --- Detection 1: PHP file inclusion errors ---
  const phpIncludeErrors = [
    { re: /Warning[^:]*:\s*(include|require|require_once|include_once)\([^)]*\).*failed to open stream/i, name: 'PHP include() error' },
    { re: /Warning:\s*file_get_contents\([^)]*\):\s*failed to open stream/i, name: 'PHP file_get_contents() error' },
    { re: /open_basedir restriction in effect/i, name: 'PHP open_basedir restriction' },
    { re: /Warning:\s*iconv\(\):\s*Detected an illegal character/i, name: 'PHP iconv error (filter chain oracle)' },
    { re: /Fatal error:.*include/i, name: 'PHP fatal include error' },
    { re: /Stream wrapper \([a-z]+\) is not allowed/i, name: 'PHP stream wrapper blocked' },
  ];

  for (const { re, name } of phpIncludeErrors) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: PHP File Inclusion Error (${name})`,
        detail: `Response contains ${name}\nThis confirms PHP file operations are processing user input\nTest with php://filter wrappers for arbitrary file read`,
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection 2: PHP source code disclosure ---
  if (code === 200) {
    // Check for PHP source appearing in non-PHP content type
    if (!respContentType.includes('php') && !respContentType.includes('html')) {
      if (/<\?php\s/.test(respBody) || /<\?=/.test(respBody)) {
        findings.push({
          title: 'DETECT: PHP Source Code Disclosure',
          detail: `PHP source code visible in response with Content-Type: ${respContentType}\nFile may be served raw instead of executed`,
          confidence: 'High',
        });
      }
    }
  }

  // --- Detection 3: Server configuration file contents ---
  const configPatterns = [
    { re: /\[MySQL\][\s\S]{0,200}password\s*=/im, name: 'MySQL config with password' },
    { re: /ServerRoot\s+"[^"]+"/m, name: 'Apache httpd.conf content' },
    { re: /DocumentRoot\s+"[^"]+"/m, name: 'Apache DocumentRoot directive' },
    { re: /<connectionStrings?>[\s\S]{0,500}<add\s/im, name: '.NET connection string' },
    { re: /DB_PASSWORD\s*=\s*[^\s]+/m, name: 'environment DB_PASSWORD' },
    { re: /DATABASE_URL\s*=\s*[^\s]+/m, name: 'environment DATABASE_URL' },
    { re: /DATABASES\s*=\s*\{[\s\S]{0,300}'PASSWORD'/m, name: 'Django DATABASES config' },
    { re: /jdbc:mysql:\/\/|jdbc:postgresql:\/\//m, name: 'JDBC connection string' },
  ];

  for (const { re, name } of configPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: Configuration File Content (${name})`,
        detail: `Response contains server configuration content: ${name}\nLikely successful file read or inclusion`,
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection 4: PHP wrapper patterns in request ---
  const fullInput = path + '?' + query + ' ' + reqBody;
  const wrapperPatterns = [
    { re: /php:\/\/filter/i, name: 'php://filter' },
    { re: /php:\/\/input/i, name: 'php://input' },
    { re: /data:\/\/text\/plain/i, name: 'data://' },
    { re: /phar:\/\//i, name: 'phar://' },
    { re: /zip:\/\//i, name: 'zip://' },
    { re: /expect:\/\//i, name: 'expect://' },
    { re: /convert\.base64-encode/i, name: 'base64 filter chain' },
    { re: /convert\.iconv/i, name: 'iconv filter chain' },
  ];

  for (const { re, name } of wrapperPatterns) {
    if (re.test(fullInput)) {
      findings.push({
        title: `DETECT: PHP Wrapper in Request (${name})`,
        detail: `Request contains PHP stream wrapper: ${name}\nStatus: ${code}\n${code >= 200 && code < 300 ? 'Wrapper may have been processed — check response for file content' : 'Wrapper was sent — check if server accepts it'}`,
        confidence: code >= 200 && code < 300 ? 'High' : 'Medium',
      });
      break;
    }
  }

  // --- Detection 5: PDF generation / export endpoints ---
  const isPdfExport = (
    respContentType.includes('application/pdf') ||
    (respHeaders['content-disposition']?.[0] ?? '').includes('.pdf') ||
    /[?&](export|format|download|print|output)=pdf/i.test('?' + query) ||
    /\/(export|generate-pdf|download|invoice|report|pdf)\b/i.test(path)
  );

  if (isPdfExport && (method === 'POST' || method === 'GET') && code === 200) {
    // Check for known vulnerable PDF libraries in response
    const pdfLibs = [
      { re: /mPDF/i, name: 'mPDF' },
      { re: /dompdf/i, name: 'dompdf' },
      { re: /PD4ML/i, name: 'PD4ML' },
      { re: /wkhtmltopdf/i, name: 'wkhtmltopdf' },
    ];

    let libName = 'unknown';
    for (const { re, name } of pdfLibs) {
      if (re.test(respBody)) {
        libName = name;
        break;
      }
    }

    findings.push({
      title: 'DETECT: PDF Generation Endpoint',
      detail: `PDF export/generation endpoint detected\nLibrary: ${libName}\nTest for SSRF via HTML injection in template, LFI via annotation/attachment tags\nCheck for: <annotation>, @font-face src, <pd4ml:attachment>, <link rel=stylesheet>`,
      confidence: 'Medium',
    });
  }

  // --- Detection 6: SCSS/SASS compiler errors leaking file content ---
  if (/Error:\s*Invalid CSS after/i.test(respBody) || /SassError|SyntaxError.*scss/i.test(respBody)) {
    findings.push({
      title: 'DETECT: SCSS/SASS Compiler Error',
      detail: 'Response contains SCSS/SASS compiler error\nMay leak file contents via @import directive injection\nTest with: @import "/etc/passwd"',
      confidence: 'Medium',
    });
  }

  // --- Detection 7: Lucee/ColdFusion admin and error paths ---
  const cflmPaths = /\/(lucee|railo|cfide|cf_scripts)\//i;
  if (cflmPaths.test(path) && code === 200) {
    findings.push({
      title: 'DETECT: CFML Admin/Debug Path Accessible',
      detail: `CFML admin or debug path accessible: ${path}\nTest for LFI via error mapping, admin panel exploitation`,
      confidence: 'Medium',
    });
  }

  // --- Detection 8: Document conversion endpoints ---
  const docConversionPaths = /\/(convert|preview|render|transform|export)\b/i;
  const reqContentType = (lowerHeaders(request.getHeaders())['content-type']?.[0] ?? '').toLowerCase();
  const isDocUpload = reqContentType.includes('multipart') && (
    /filename="[^"]*\.(docx|xlsx|odt|ods|pptx|eps|rtf)"/i.test(reqBody)
  );

  if (docConversionPaths.test(path) && isDocUpload && code === 200) {
    findings.push({
      title: 'DETECT: Document Conversion Endpoint',
      detail: 'Document conversion endpoint accepting office/document uploads\nTest for: LibreOffice OLE text section LFI, macro execution, external entity references',
      confidence: 'Medium',
    });
  }

  // --- Detection 9: Base64-encoded file content in response ---
  if (code === 200 && respContentType.includes('json')) {
    // Look for large base64 blobs that might be file contents
    const b64Match = respBody.match(/"[^"]*":\s*"([A-Za-z0-9+/]{100,}={0,2})"/);
    if (b64Match) {
      try {
        const decoded = atob(b64Match[1].substring(0, 40));
        // Check if decoded content looks like a file
        if (/root:|<\?php|<\?xml|#!\/bin|-----BEGIN/.test(decoded)) {
          findings.push({
            title: 'DETECT: Base64-Encoded File Content in Response',
            detail: `Large base64 blob in JSON response decodes to file-like content\nMay indicate php://filter base64 read or encoded file disclosure`,
            confidence: 'High',
          });
        }
      } catch (e) {
        // Not valid base64, skip
      }
    }
  }

  // --- Detection 10: Unix/Windows file content in response (successful LFI) ---
  if (code === 200) {
    const lfiContentPatterns = [
      { re: /root:x:0:0:/, name: '/etc/passwd content' },
      { re: /daemon:x:[0-9]+:[0-9]+:/, name: '/etc/passwd content (daemon)' },
      { re: /\[boot loader\]/i, name: 'Windows boot.ini content' },
      { re: /^\[extensions\]\s*$/m, name: 'Windows win.ini content' },
      { re: /-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, name: 'private key in response' },
    ];

    for (const { re, name } of lfiContentPatterns) {
      if (re.test(respBody)) {
        findings.push({
          title: `DETECT: LFI File Content in Response (${name})`,
          detail: `Response contains ${name}\nThis indicates successful file inclusion or read`,
          confidence: 'High',
        });
        break;
      }
    }
  }

  // --- Detection 11: Session file content patterns ---
  if (code === 200 && /\w+\|s:\d+:"[^"]*";/.test(respBody)) {
    findings.push({
      title: 'DETECT: PHP Serialized Session Data in Response',
      detail: 'Response contains PHP serialized session format (key|s:N:"value";)\nLikely LFI reading session files — test session poisoning for RCE',
      confidence: 'High',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-lfi-response:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nSkill: ~/.claude/skills/file-inclusion/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
