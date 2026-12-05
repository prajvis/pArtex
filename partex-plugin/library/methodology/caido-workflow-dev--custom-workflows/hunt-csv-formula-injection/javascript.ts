/**
 * OpenHunt Detection: CSV / Formula Injection Surface
 * ID: hunt-csv-formula-injection
 * Category: Injection (Derived)
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/csv-injection/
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
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respDisposition = (respHeaders['content-disposition']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // =========================================================================
  // PRONG A: Response-side — CSV/spreadsheet export detection
  // =========================================================================

  // --- Detection A1: CSV/spreadsheet Content-Type ---
  const isCsvContentType = (
    respContentType.includes('text/csv') ||
    respContentType.includes('application/vnd.ms-excel') ||
    respContentType.includes('application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
  );

  if (isCsvContentType) {
    const ctSlug = respContentType.includes('text/csv') ? 'csvct'
      : respContentType.includes('openxmlformats') ? 'xlsxct' : 'xlsct';
    findings.push({
      title: 'DETECT: CSV/Spreadsheet Export Endpoint',
      detail: 'Response Content-Type indicates a CSV or spreadsheet file export.\n'
        + 'Content-Type: ' + respContentType + '\n'
        + 'If user-controlled data populates exported cells, formula injection is possible.\n'
        + 'Test: inject =cmd|"/C calc"|z into any input field that appears in exports, then trigger export and open in Excel/LibreOffice.',
      confidence: 'High',
      slug: ctSlug,
    });
  }

  // --- Detection A2: Content-Disposition attachment with spreadsheet filename ---
  if (!isCsvContentType && respDisposition.includes('attachment')) {
    const filenameMatch = respDisposition.match(/filename[^;=\n]*=\s*["']?([^"';\n]+)/i);
    const filename = filenameMatch ? filenameMatch[1].trim().toLowerCase() : '';
    if (filename.endsWith('.csv') || filename.endsWith('.xls') || filename.endsWith('.xlsx')) {
      const extSlug = filename.endsWith('.csv') ? 'csvdisp'
        : filename.endsWith('.xlsx') ? 'xlsxdisp' : 'xlsdisp';
      findings.push({
        title: 'DETECT: CSV/Spreadsheet Export Endpoint (Content-Disposition)',
        detail: 'Response Content-Disposition attachment header references a spreadsheet filename: ' + filename + '\n'
          + 'Export/download endpoint identified as potential formula injection surface.\n'
          + 'Test: inject =cmd|"/C calc"|z into any user-controlled fields that appear in this export.',
        confidence: 'High',
        slug: extSlug,
      });
    }
  }

  // --- Detection A3: Unescaped formula characters in CSV body ---
  if (respContentType.includes('text/csv') && respBody.length > 0) {
    // DDE / dangerous formula patterns that must not appear unescaped (without leading ')
    const ddePatterns = [
      { re: /=cmd\|/i, name: '=cmd| DDE command injection pattern' },
      { re: /\+cmd\|/i, name: '+cmd| DDE command injection pattern' },
      { re: /=WEBSERVICE\(/i, name: '=WEBSERVICE() SSRF formula' },
      { re: /=IMPORTDATA\(/i, name: '=IMPORTDATA() SSRF formula (Google Sheets)' },
      { re: /=HYPERLINK\(/i, name: '=HYPERLINK() SSRF/phishing formula' },
      { re: /@SUM\(/i, name: '@SUM() legacy Lotus formula (@ prefix)' },
    ];

    for (const { re, name } of ddePatterns) {
      if (re.test(respBody)) {
        findings.push({
          title: 'DETECT: Unescaped DDE/Formula Pattern in CSV Response',
          detail: 'Dangerous formula pattern found unescaped in CSV response body: ' + name + '\n'
            + 'This confirms the application does not sanitise formula characters before export.\n'
            + 'A spreadsheet application opening this file may execute the formula.\n'
            + 'Skill: ~/.claude/skills/csv-injection/',
          confidence: 'High',
          slug: 'ddebody',
        });
        break;
      }
    }

    // Check for any field starting with =, +, -, @ without leading single-quote escape
    // Only flag when it does not look like a numeric value (e.g. -1 is fine, -cmd is not)
    if (
      !findings.some(f => f.slug === 'ddebody') &&
      /(?:^|,|\r?\n)[=+@](?![0-9])[A-Za-z]/m.test(respBody)
    ) {
      findings.push({
        title: 'DETECT: Unescaped Formula Start Character in CSV Response',
        detail: 'CSV response body contains one or more cell values starting with =, +, or @ followed by alphabetic characters, without a leading single-quote escape.\n'
          + 'This indicates the exporter does not sanitise formula injection characters.\n'
          + 'Test: confirm by injecting =CONCAT(A1,B1) into an input field and triggering export.',
        confidence: 'Medium',
        slug: 'formulachar',
      });
    }
  }

  // =========================================================================
  // PRONG B: Request-side — export endpoint path/parameter patterns
  // =========================================================================

  // --- Detection B1: Export endpoint path patterns ---
  const exportPathPatterns = [
    { re: /\/export\b/i, name: '/export path segment' },
    { re: /\/download\b/i, name: '/download path segment' },
    { re: /\/report\b/i, name: '/report path segment' },
    { re: /\/csv\b/i, name: '/csv path segment' },
    { re: /\/excel\b/i, name: '/excel path segment' },
    { re: /\/spreadsheet\b/i, name: '/spreadsheet path segment' },
  ];

  const fullInput = query + ' ' + reqBody;

  // Export query parameter patterns
  const exportParamPatterns = [
    { re: /(?:^|[?&])format=(?:csv|xls|xlsx)(?:&|$)/i, name: 'format=csv/xls/xlsx query parameter' },
    { re: /(?:^|[?&])export=true(?:&|$)/i, name: 'export=true query parameter' },
    { re: /(?:^|[?&])download=true(?:&|$)/i, name: 'download=true query parameter' },
    { re: /(?:^|[?&])type=(?:csv|xls|xlsx)(?:&|$)/i, name: 'type=csv/xls/xlsx query parameter' },
  ];

  let exportPathMatch = null;
  for (const { re, name } of exportPathPatterns) {
    if (re.test(path)) {
      exportPathMatch = name;
      break;
    }
  }

  let exportParamMatch = null;
  for (const { re, name } of exportParamPatterns) {
    if (re.test(query) || re.test(reqBody)) {
      exportParamMatch = name;
      break;
    }
  }

  if (exportPathMatch || exportParamMatch) {
    const matchDesc = exportPathMatch
      ? exportPathMatch
      : (exportParamMatch || 'export parameter');
    findings.push({
      title: 'DETECT: CSV Export Endpoint Pattern in Request',
      detail: 'Request matches an export/download endpoint pattern: ' + matchDesc + '\n'
        + 'Path: ' + path + '\n'
        + 'If user-controlled data is included in the exported file without escaping, formula injection is possible.\n'
        + 'Test: supply =cmd|"/C calc"|z as input to user-controlled fields, trigger the export, open in Excel.',
      confidence: 'Low',
      slug: 'exportpath',
    });
  }

  // --- Detection B2: Formula injection probe patterns in request ---
  // Match values that start with =, +, -, @ followed by uppercase function name and (
  // or the tab-bypass pattern %09=
  const formulaProbePatterns = [
    { re: /(?:^|[=&])([=+\-@][A-Z]{2,}\()/, name: 'formula-like value (uppercase function after injection char)' },
    { re: /%09=/, name: 'tab-bypass formula probe (%09=)' },
    { re: /=cmd\|/i, name: '=cmd| DDE probe in request' },
    { re: /=WEBSERVICE\(/i, name: '=WEBSERVICE() probe in request' },
    { re: /=IMPORTDATA\(/i, name: '=IMPORTDATA() probe in request' },
  ];

  for (const { re, name } of formulaProbePatterns) {
    if (re.test(fullInput)) {
      findings.push({
        title: 'DETECT: Formula Injection Probe in Request',
        detail: 'Request parameters or body contain a pattern that looks like a formula injection probe: ' + name + '\n'
          + 'This may be a legitimate user submission or a manual/automated injection test.\n'
          + 'If this data reaches an exported CSV/XLS file unescaped, it could execute when opened in a spreadsheet application.',
        confidence: 'Medium',
        slug: 'reqprobe',
      });
      break;
    }
  }

  // =========================================================================
  // Create findings
  // =========================================================================

  for (const f of findings) {
    const dedupeKey = 'detect:hunt-csv-formula-injection:' + host + ':' + path + ':' + f.slug;

    await sdk.findings.create({
      title: f.title,
      description: 'Host: ' + host + '\nPath: ' + path + '\nMethod: ' + method + '\nConfidence: ' + f.confidence + '\n' + f.detail + '\nSkill: ~/.claude/skills/csv-injection/',
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
