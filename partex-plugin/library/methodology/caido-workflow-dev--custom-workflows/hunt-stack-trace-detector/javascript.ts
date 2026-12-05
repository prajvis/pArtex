/**
 * OpenHunt Detection: Stack Trace Detector
 * ID: hunt-stack-trace-detector
 * Category: Information Disclosure
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/sql-injection/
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
  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Skip binary responses
  if (contentType.includes('image/') || contentType.includes('audio/')
      || contentType.includes('video/') || contentType.includes('application/octet-stream')
      || contentType.includes('font/') || contentType.includes('application/pdf')
      || contentType.includes('application/zip')) return;

  const body = response.getBody()?.toText() ?? '';
  if (!body) return;

  const findings = [];

  // --- Java ---
  if (/at [a-z]+\.[a-zA-Z]+\./.test(body) || /java\.lang\./.test(body) || body.includes('Caused by:')) {
    const evidence = body.substring(0, 300);
    findings.push({
      title: 'DETECT: Java Stack Trace Exposed',
      slug: 'java',
      detail: `Java stack trace detected in response\nExposes: class names, package structure, file paths, line numbers\nEvidence: ${evidence}`,
      confidence: 'High',
    });
  }

  // --- Python ---
  if (/Traceback \(most recent call last\)/.test(body) || /File ".*\.py", line \d+/.test(body)) {
    const evidence = body.substring(0, 300);
    findings.push({
      title: 'DETECT: Python Stack Trace Exposed',
      slug: 'python',
      detail: `Python traceback detected in response\nExposes: file paths, function names, line numbers, local variables\nEvidence: ${evidence}`,
      confidence: 'High',
    });
  }

  // --- Node.js ---
  if (/at Object\.<anonymous>/.test(body) || /at Module\./.test(body)
      || (/node_modules\//.test(body) && /at\s+/.test(body))
      || /at\s+\w+\.\w+\s+\[.*\]\s+\([^)]+\.js:\d+:\d+\)/.test(body)
      || /at\s+\w+\s+\((?:internal\/|node:)/.test(body)) {
    const evidence = body.substring(0, 300);
    findings.push({
      title: 'DETECT: Node.js Stack Trace Exposed',
      slug: 'nodejs',
      detail: `Node.js stack trace detected in response\nExposes: file paths, module names, internal function calls\nEvidence: ${evidence}`,
      confidence: 'High',
    });
  }

  // --- PHP ---
  if (/Fatal error:.*in.*on line/.test(body) || /Warning:.*in.*on line/.test(body)
      || /Stack trace:.*#\d/.test(body)) {
    const evidence = body.substring(0, 300);
    findings.push({
      title: 'DETECT: PHP Stack Trace Exposed',
      slug: 'php',
      detail: `PHP error/stack trace detected in response\nExposes: file paths, line numbers, function arguments, potentially database queries\nEvidence: ${evidence}`,
      confidence: 'High',
    });
  }

  // --- Go ---
  if (/goroutine \d+/.test(body) || (/panic:/.test(body) && /\.go:\d+/.test(body))
      || (/\.go:\d+/.test(body) && /at\s+/.test(body))) {
    const evidence = body.substring(0, 300);
    findings.push({
      title: 'DETECT: Go Stack Trace Exposed',
      slug: 'go',
      detail: `Go panic/stack trace detected in response\nExposes: goroutine state, file paths, function names, line numbers\nEvidence: ${evidence}`,
      confidence: 'High',
    });
  }

  // --- Ruby ---
  if (/\.rb:\d+:in/.test(body) || (/NoMethodError/.test(body) && /\.rb/.test(body))) {
    const evidence = body.substring(0, 300);
    findings.push({
      title: 'DETECT: Ruby Stack Trace Exposed',
      slug: 'ruby',
      detail: `Ruby stack trace detected in response\nExposes: file paths, method names, line numbers, gem versions\nEvidence: ${evidence}`,
      confidence: 'High',
    });
  }

  // --- .NET ---
  if (/at .*\(.*\) in .*:line \d+/.test(body) || /Server Error in.*Application/.test(body)
      || (/Stack Trace:/.test(body) && /at System/.test(body))) {
    const evidence = body.substring(0, 300);
    findings.push({
      title: 'DETECT: .NET Stack Trace Exposed',
      slug: 'dotnet',
      detail: `.NET stack trace detected in response\nExposes: namespace structure, method signatures, file paths, line numbers\nEvidence: ${evidence}`,
      confidence: 'High',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-stack-trace:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Extract internal paths and version info from the trace. Use disclosed structure for targeted injection or path traversal.\nSkill: ~/.claude/skills/sql-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
