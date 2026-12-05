/**
 * OpenHunt Detection: DOM Sink Collector
 * ID: hunt-dom-sink-collector
 * Category: XSS & Client-Side
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/xss-injection/
 * Community overlap: owasptop25 (complements by analyzing JS response bodies for DOM XSS patterns rather than parameter names)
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
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only scan JavaScript responses
  if (
    !respContentType.includes('text/javascript') &&
    !respContentType.includes('application/javascript') &&
    !respContentType.includes('application/x-javascript')
  ) return;

  const respBody = response.getBody()?.toText() ?? '';

  // Guard body size: skip if > 500KB
  if (respBody.length > 500000) return;

  // --- DOM Sink patterns ---
  const sinkPatterns = [
    { name: 'innerHTML', re: /\.innerHTML\s*=/ },
    { name: 'outerHTML', re: /\.outerHTML\s*=/ },
    { name: 'document.write(', re: /document\.write\s*\(/ },
    { name: 'document.writeln(', re: /document\.writeln\s*\(/ },
    { name: '.html(', re: /\.html\s*\(/ },
    { name: 'eval(', re: /\beval\s*\(/ },
    { name: 'Function(', re: /\bFunction\s*\(/ },
    { name: 'setTimeout( [string]', re: /setTimeout\s*\(\s*["'`]/ },
    { name: 'setInterval( [string]', re: /setInterval\s*\(\s*["'`]/ },
    { name: 'location.href =', re: /location\.href\s*=/ },
    { name: 'location.assign(', re: /location\.assign\s*\(/ },
    { name: 'location.replace(', re: /location\.replace\s*\(/ },
  ];

  // --- Taint source patterns ---
  const sourcePatterns = [
    { name: 'location.hash', re: /location\.hash/ },
    { name: 'location.search', re: /location\.search/ },
    { name: 'location.href', re: /location\.href(?!\s*=)/ },
    { name: 'document.referrer', re: /document\.referrer/ },
    { name: 'window.name', re: /window\.name/ },
    { name: 'postMessage', re: /postMessage|addEventListener\s*\(\s*['"]message['"]/ },
  ];

  const foundSinks = sinkPatterns.filter(s => s.re.test(respBody)).map(s => s.name);
  const foundSources = sourcePatterns.filter(s => s.re.test(respBody)).map(s => s.name);

  // Need at least one sink AND one source
  if (foundSinks.length === 0 || foundSources.length === 0) return;

  const dedupeKey = `detect:hunt-dom-sink-collector:${host}:${path}`;

  await sdk.findings.create({
    title: 'DETECT: DOM Sink + Taint Source in JS',
    description: `Host: ${host}\nPath: ${path}\nSinks found: ${foundSinks.join(', ')}\nSources found: ${foundSources.join(', ')}\nJS response contains ${foundSinks.length} dangerous DOM sink(s) alongside ${foundSources.length} taint source(s), indicating potential DOM XSS.\nNext step: Trace data flow from source to sink to confirm exploitability\nSkill: ~/.claude/skills/xss-injection/`,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
