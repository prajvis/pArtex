/**
 * OpenHunt Detection: Tabnabbing Surface
 * ID: hunt-tabnabbing-surface
 * Category: XSS & Client-Side
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/tabnabbing/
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

  const code = response.getCode();
  if (code !== 200) return;

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only scan HTML responses
  if (!contentType.includes('text/html')) return;

  const host = request.getHost();
  const path = request.getPath();
  const respBody = response.getBody()?.toText() ?? '';

  if (!respBody) return;

  const indicators = [];

  // --- Detection 1: target="_blank" without noopener ---
  // Find all anchor tags with target="_blank"
  const blankTargetRe = /<a\s[^>]*target\s*=\s*["']_blank["'][^>]*>/gi;
  let match;
  let unsafeBlankCount = 0;

  while ((match = blankTargetRe.exec(respBody)) !== null) {
    const tag = match[0];
    // Check if the tag contains rel="noopener" or rel="noreferrer noopener"
    if (!/rel\s*=\s*["'][^"']*noopener[^"']*["']/i.test(tag)) {
      unsafeBlankCount++;
    }
  }

  if (unsafeBlankCount > 0) {
    indicators.push(`${unsafeBlankCount} link(s) with target="_blank" missing rel="noopener" — allows reverse tabnabbing via window.opener`);
  }

  // --- Detection 2: window.open without noopener ---
  const windowOpenRe = /window\.open\s*\([^)]{0,500}\)/g;
  let unsafeWindowOpenCount = 0;

  while ((match = windowOpenRe.exec(respBody)) !== null) {
    const call = match[0];
    if (!/noopener/i.test(call)) {
      unsafeWindowOpenCount++;
    }
  }

  if (unsafeWindowOpenCount > 0) {
    indicators.push(`${unsafeWindowOpenCount} window.open() call(s) without "noopener" feature — allows reverse tabnabbing`);
  }

  // --- Detection 3: User content areas with external links ---
  const ugcPaths = /\/(comment|post|forum|blog|review|profile|message|discuss|thread|reply|feedback|article)/i;
  if (ugcPaths.test(path) && unsafeBlankCount > 0) {
    indicators.push(`User-generated content path (${path}) with unsafe target="_blank" links — attacker-controlled links can exploit reverse tabnabbing`);
  }

  if (indicators.length === 0) return;

  const dedupeKey = `detect:hunt-tabnabbing-surface:${host}:${path}`;

  await sdk.findings.create({
    title: 'DETECT: Tabnabbing Surface',
    description: `Host: ${host}\nPath: ${path}\nIndicators found: ${indicators.length}\n\n${indicators.map(i => '- ' + i).join('\n')}\n\nReverse tabnabbing allows an attacker-controlled page opened via target="_blank" to redirect the opener tab using window.opener.location. This can be used for phishing by replacing the original page with a fake login page.\nNext step: Verify links open without noopener, then test if window.opener is accessible from the opened page. Check if rel="noopener noreferrer" is missing on user-controllable links.\nSkill: ~/.claude/skills/tabnabbing/`,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
