/**
 * OpenHunt Detection: File Upload Endpoint Detector
 * ID: hunt-file-upload-detector
 * Category: File Handling
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/upload-insecure-files/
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
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqBody = request.getBody()?.toText() ?? '';
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respBody = response.getBody()?.toText() ?? '';
  const contentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Skip non-success responses and large bodies
  if (code < 200 || code >= 400) return;
  if (respBody.length > 500000) return;

  const findings = [];

  // --- Detection 1: Multipart file upload requests ---
  const isMultipart = contentType.includes('multipart/form-data');
  if (isMultipart) {
    const filenameMatch = reqBody.match(/filename="([^"]+)"/i);
    const uploadedFilename = filenameMatch ? filenameMatch[1] : '';

    // Check for dangerous extensions in uploaded filename
    const dangerousExts = /\.(php[0-9]?|phtml|phar|pht|asp|aspx|ashx|asmx|cer|config|jsp|jspx|do|py|rb|pl|cgi|sh|bat|exe|dll|msi|war|jar)$/i;
    const hasNullByte = /%00|\\u0000|\x00/.test(uploadedFilename);
    const hasTraversal = /(\.\.[\/\\]|%2e%2e(%2f|%5c)|%252e)/i.test(uploadedFilename);
    const hasDoubleExt = /\.\w+\.\w+$/.test(uploadedFilename) && dangerousExts.test(uploadedFilename);
    const hasSemicolon = /\.\w+;/.test(uploadedFilename); // IIS semicolon trick
    const hasHtaccess = /^\.htaccess$|^web\.config$/i.test(uploadedFilename);

    let severity = 'Medium';
    let detail = `Multipart upload detected. Filename: ${uploadedFilename || '(empty)'}`;

    if (hasNullByte) {
      severity = 'High';
      detail += '\nNull byte in filename — possible extension bypass';
    }
    if (hasTraversal) {
      severity = 'High';
      detail += '\nPath traversal in filename — possible write to arbitrary path';
    }
    if (hasDoubleExt) {
      severity = 'High';
      detail += '\nDangerous double extension — possible execution bypass';
    }
    if (hasSemicolon) {
      severity = 'High';
      detail += '\nSemicolon in filename — possible IIS parsing trick';
    }
    if (hasHtaccess) {
      severity = 'High';
      detail += '\n.htaccess/web.config upload — possible server config override';
    }
    if (dangerousExts.test(uploadedFilename) && !hasDoubleExt) {
      severity = 'High';
      detail += `\nDangerous executable extension uploaded: ${uploadedFilename}`;
    }

    findings.push({
      title: 'DETECT: File Upload Endpoint',
      detail: detail,
      confidence: severity,
    });
  }

  // --- Detection 1b: PUT-based file upload ---
  if (method === 'PUT' && !isMultipart && code >= 200 && code < 300) {
    const dangerousExts = /\.(php[0-9]?|phtml|phar|pht|asp|aspx|ashx|asmx|cer|config|jsp|jspx|do|py|rb|pl|cgi|sh|bat|exe|dll|msi|war|jar)$/i;
    if (dangerousExts.test(path)) {
      findings.push({
        title: 'DETECT: PUT-Based File Upload (Dangerous Extension)',
        detail: `PUT request to ${path} returned ${code}\nDangerous file extension in path — WebDAV/REST file upload surface\nTest: upload web shell via PUT and verify execution`,
        confidence: 'High',
      });
    } else if (/\/(uploads?|files?|media|content|static|assets)\//i.test(path)) {
      findings.push({
        title: 'DETECT: PUT-Based File Upload',
        detail: `PUT request to upload path ${path} returned ${code}\nDirect file upload via PUT method — test for unrestricted file type upload`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 2: Upload response patterns ---
  if (respContentType.includes('application/json') && (method === 'POST' || method === 'PUT')) {
    const uploadResponsePatterns = [
      /"url"\s*:\s*"[^"]*\.(php|aspx|jsp|phtml|phar)"/i,
      /"path"\s*:\s*"(\/[\w.-]+)+\/[^"]*\.(php|aspx|jsp)"/i,
      /"filename"\s*:\s*"[^"]+"/,
      /"uploaded"\s*:\s*(true|1)/i,
      /"file_url"\s*:\s*"/i,
      /"download_url"\s*:\s*"/i,
    ];

    const matchedPatterns = [];
    for (const pat of uploadResponsePatterns) {
      const m = respBody.match(pat);
      if (m) matchedPatterns.push(m[0].substring(0, 80));
    }

    // Check for path disclosure in upload response
    const pathDisclosure = respBody.match(/"path"\s*:\s*"(\/[^"]{5,})"/);
    if (pathDisclosure) {
      matchedPatterns.push(`Path disclosed: ${pathDisclosure[1].substring(0, 60)}`);
    }

    if (matchedPatterns.length > 0 && !isMultipart) {
      findings.push({
        title: 'DETECT: Upload Response Pattern',
        detail: `Upload response indicators in JSON:\n${matchedPatterns.join('\n')}`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 3: Content-Type echo (server reflects client Content-Type) ---
  if (isMultipart) {
    const filenameMatch = reqBody.match(/Content-Type:\s*([^\r\n]+)/i);
    if (filenameMatch) {
      const clientMime = filenameMatch[1].trim().toLowerCase();
      if (respContentType === clientMime && (clientMime.includes('text/html') || clientMime.includes('image/svg'))) {
        findings.push({
          title: 'DETECT: Upload Content-Type Echo',
          detail: `Server echoes client Content-Type: ${clientMime}\nMay allow XSS via uploaded file serving`,
          confidence: 'High',
        });
      }
    }
  }

  // --- Detection 4: Missing Content-Disposition on file serving ---
  const fileServingPaths = /\/(uploads?|files?|media|attachments?|assets|static|content|images?|documents?)\//i;
  if (fileServingPaths.test(path) && method === 'GET' && code === 200) {
    const contentDisposition = respHeaders['content-disposition']?.[0] ?? '';
    if (!contentDisposition.includes('attachment') && (respContentType.includes('text/html') || respContentType.includes('image/svg'))) {
      findings.push({
        title: 'DETECT: Inline File Serving (XSS Risk)',
        detail: `File served inline without Content-Disposition: attachment\nContent-Type: ${respContentType}\nMay allow stored XSS via uploaded HTML/SVG`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 5: Two-step upload flow indicators ---
  if (method === 'GET' || method === 'OPTIONS') {
    const query = request.getQuery() ?? '';
    const twoStepParams = /[?&](name|filename|contentType|mime|type)=/i;
    if (twoStepParams.test('?' + query)) {
      findings.push({
        title: 'DETECT: Two-Step Upload Initialization',
        detail: `GET/OPTIONS request with upload initialization params: ${query.substring(0, 100)}\nMay indicate pre-signed URL or two-step upload flow`,
        confidence: 'Low',
      });
    }
  }

  // --- Detection 6: Archive upload (zip slip surface) ---
  if (isMultipart) {
    const archiveExts = /filename="[^"]*\.(zip|tar|tar\.gz|tgz|jar|war|7z|rar|cpio|apk)"/i;
    if (archiveExts.test(reqBody)) {
      findings.push({
        title: 'DETECT: Archive Upload (Zip Slip Surface)',
        detail: `Archive file uploaded — potential zip slip / symlink traversal surface\nTest with crafted archive containing ../entries`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 7: Image processor disclosure in errors ---
  if (code >= 400 || respBody.length < 5000) {
    const processorPatterns = [
      { re: /ImageMagick|Magick|GraphicsMagick/i, name: 'ImageMagick' },
      { re: /exiftool/i, name: 'ExifTool' },
      { re: /Ghostscript/i, name: 'Ghostscript' },
      { re: /FFmpeg/i, name: 'FFmpeg' },
      { re: /LibreOffice|unoconv/i, name: 'LibreOffice' },
      { re: /imagecreatefrom|PHP-GD|imagepng|imagejpeg/i, name: 'PHP-GD' },
      { re: /Batik|batik-rasterizer/i, name: 'Apache Batik' },
      { re: /wkhtmltopdf|pdfkit|htmldoc/i, name: 'HTML-to-PDF converter' },
    ];

    for (const { re, name } of processorPatterns) {
      if (re.test(respBody)) {
        findings.push({
          title: `DETECT: Image/Doc Processor Disclosed (${name})`,
          detail: `${name} detected in response body\nTest for processor-specific exploits (SSRF, RCE, LFI)`,
          confidence: 'Medium',
        });
        break; // One processor finding per response is enough
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-file-upload-detector:${host}:${path}:${f.title.replace(/[^a-zA-Z]/g, '').substring(0, 30)}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test upload validation bypass, extension filtering, path traversal in filename\nSkill: ~/.claude/skills/upload-insecure-files/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
