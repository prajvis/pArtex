/**
 * OpenHunt Detection: Zip Slip Surface
 * ID: hunt-zip-slip-surface
 * Category: File Handling
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/zip-slip/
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
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqBody = request.getBody()?.toText() ?? '';
  const code = response.getCode();
  const respBody = response.getBody()?.toText() ?? '';
  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();

  const findings = [];

  const isMultipart = reqContentType.includes('multipart/form-data');
  const archiveExts = /filename="[^"]*\.(zip|tar|tar\.gz|tgz|jar|war|apk|7z|rar)"/i;
  const hasArchiveUpload = isMultipart && archiveExts.test(reqBody);

  // --- Detection 1: Archive upload endpoints ---
  if (hasArchiveUpload) {
    const filenameMatch = reqBody.match(/filename="([^"]+)"/i);
    const uploadedFilename = filenameMatch ? filenameMatch[1] : '(unknown)';
    findings.push({
      title: 'DETECT: Archive Upload Endpoint',
      detail: `Archive file uploaded: ${uploadedFilename}\nMultipart upload with archive extension detected\nTest with crafted archive containing entries with ../ path traversal to write outside extraction directory`,
      confidence: 'Medium',
    });
  }

  // --- Detection 2: Plugin/import features ---
  const importPaths = /\/(import|upload|install|deploy|restore|backup|plugin|extension|theme|component|template|package|module|addon|bundle|firmware|update)(s)?(\/|$|\?)/i;
  if (importPaths.test(path) && (method === 'POST' || method === 'PUT')) {
    findings.push({
      title: 'DETECT: Plugin/Import Upload Path',
      detail: `Import/install path detected: ${path}\nMethod: ${method}\nPlugin and import endpoints commonly accept archive files for extraction\nTest with archive upload containing traversal entries`,
      confidence: 'Low',
    });
  }

  // --- Detection 3: Extraction error disclosure ---
  if (respBody) {
    const extractionPatterns = [
      { re: /\bextract(?:ing|ion|ed)?\b/i, label: 'extract' },
      { re: /\bunzip(?:ping|ped)?\b/i, label: 'unzip' },
      { re: /\binflat(?:e|ing|ed)\b/i, label: 'inflate' },
      { re: /\bdecompress(?:ing|ed|ion)?\b/i, label: 'decompress' },
      { re: /\bZipArchive\b/, label: 'ZipArchive (PHP)' },
      { re: /\btarfile\b/, label: 'tarfile (Python)' },
      { re: /\bZipInputStream\b/, label: 'ZipInputStream (Java)' },
      { re: /extraction\s+failed/i, label: 'extraction failed error' },
      { re: /\bArchive::(?:Zip|Tar)\b/, label: 'Archive library' },
      { re: /\bruntime\s+error.*(?:zip|tar|extract)/i, label: 'runtime error with archive reference' },
    ];

    const matched = [];
    for (const { re, label } of extractionPatterns) {
      if (re.test(respBody)) {
        matched.push(label);
      }
    }

    if (matched.length > 0) {
      findings.push({
        title: 'DETECT: Archive Extraction Disclosure',
        detail: `Archive processing indicators in response body:\n${matched.map(m => '- ' + m).join('\n')}\nServer performs archive extraction — test for zip slip by uploading crafted archive with ../ entries`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 4: Archive with traversal sequences ---
  if (hasArchiveUpload) {
    const hasTraversal = /(\.\.\/)|(\.\.\\)|(%2e%2e%2f)|(%2e%2e%5c)|(%2e%2e\/)/i.test(reqBody);
    if (hasTraversal) {
      findings.push({
        title: 'DETECT: Archive Upload with Traversal Sequences',
        detail: `Archive upload contains path traversal sequences (../ or encoded variants)\nThis may indicate an active zip slip exploitation attempt or test\nCheck if the server extracts archive contents without sanitizing entry paths`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 5: Successful archive extraction ---
  if (hasArchiveUpload && code >= 200 && code < 300) {
    const successIndicators = /\b(success|extracted|uploaded|completed|processed|installed|imported|deployed)\b/i;
    if (successIndicators.test(respBody)) {
      const matchedWord = respBody.match(successIndicators)?.[0] ?? '';
      findings.push({
        title: 'DETECT: Successful Archive Extraction',
        detail: `Archive upload returned ${code} with success indicator: "${matchedWord}"\nServer appears to accept and process archive files\nHigh-value zip slip target — test with crafted archive containing traversal entries like ../../etc/cron.d/shell`,
        confidence: 'High',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-zip-slip-surface:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Create a malicious archive with entries containing ../ path traversal and upload to test for zip slip\nSkill: ~/.claude/skills/zip-slip/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
