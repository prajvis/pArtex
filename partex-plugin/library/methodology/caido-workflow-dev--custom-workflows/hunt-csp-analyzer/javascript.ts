/**
 * OpenHunt Detection: CSP Analyzer
 * ID: hunt-csp-analyzer
 * Category: XSS & Client-Side
 * Colour: #f59e0b
 * Dedup: per-host
 * Skill refs: ~/.claude/skills/csp-bypass/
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
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only text/html responses
  if (!contentType.includes('text/html')) return;
  if (code < 200 || code >= 300) return;

  const dedupeKey = `detect:hunt-csp-analyzer:${host}`;

  const cspHeader = respHeaders['content-security-policy']?.[0] ?? '';
  const respBody = response.getBody()?.toText() ?? '';

  // Determine CSP value — check header first, then meta tag
  let cspValue = cspHeader;
  let cspSource = 'header';

  // Check CSP in meta tags if no header CSP (SPAs often set CSP via meta tags)
  if (!cspValue && respBody) {
    const metaMatch = respBody.match(/<meta\s+http-equiv\s*=\s*["']Content-Security-Policy["']\s+content\s*=\s*["']([^"']+)["']/i);
    if (metaMatch) {
      cspValue = metaMatch[1];
      cspSource = 'meta-tag';
    }
  }

  // Case 1: No CSP at all — only flag if page has dynamic content
  if (!cspValue) {
    const hasDynamicContent = /<script[\s>]/i.test(respBody) || /<form[\s>]/i.test(respBody) || /<iframe[\s>]/i.test(respBody);
    if (!hasDynamicContent) return;

    await sdk.findings.create({
      title: 'DETECT: Missing Content-Security-Policy',
      description: `Host: ${host}\nPath: ${path}\nConfidence: Medium\nNo Content-Security-Policy header or meta tag found on HTML response. The application has no CSP-based XSS mitigation.\nNext step: Implement a Content-Security-Policy header. Start with report-only mode to avoid breaking functionality.\nSkill: ~/.claude/skills/csp-bypass/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
    return;
  }

  // Case 2: CSP present — analyze for weaknesses
  const issues = [];
  const directives = {};

  for (const part of cspValue.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    directives[name] = tokens.slice(1).map(t => t.toLowerCase());
  }

  const scriptSrc = directives['script-src'] ?? null;
  const defaultSrc = directives['default-src'] ?? null;
  const effectiveScriptSrc = scriptSrc ?? defaultSrc;

  // 1. Missing script-src (and no default-src fallback)
  if (!effectiveScriptSrc) {
    issues.push("No 'script-src' or 'default-src' directive — scripts unrestricted");
  }

  if (effectiveScriptSrc) {
    // 2. unsafe-inline
    if (effectiveScriptSrc.includes("'unsafe-inline'")) {
      issues.push("'unsafe-inline' in script-src — inline scripts allowed, XSS trivial");
    }

    // 3. unsafe-eval
    if (effectiveScriptSrc.includes("'unsafe-eval'")) {
      issues.push("'unsafe-eval' in script-src — eval() and similar APIs allowed");
    }

    // 4. Wildcard in script-src or default-src
    if (effectiveScriptSrc.includes('*')) {
      issues.push("Wildcard '*' in script-src — scripts loadable from any origin");
    }

    // 5. data: in script-src
    if (effectiveScriptSrc.includes('data:')) {
      issues.push("'data:' in script-src — allows script injection via data URIs");
    }

    // 6. nonce-only without strict-dynamic
    const hasNonce = effectiveScriptSrc.some(v => v.startsWith("'nonce-"));
    const hasStrictDynamic = effectiveScriptSrc.includes("'strict-dynamic'");
    if (hasNonce && !hasStrictDynamic) {
      issues.push("Nonce-based CSP without 'strict-dynamic' — propagated scripts not covered");
    }
  }

  // Check default-src for wildcard independently if script-src exists
  if (scriptSrc && defaultSrc && defaultSrc.includes('*')) {
    issues.push("Wildcard '*' in default-src — broad fallback for unspecified directives");
  }

  // 7. object-src 'none' absence
  const objectSrc = directives['object-src'] ?? null;
  if (!objectSrc || !objectSrc.includes("'none'")) {
    issues.push("'object-src' not set to 'none' — plugin-based XSS possible (Flash, Java)");
  }

  // 8. base-uri absence
  if (!directives['base-uri']) {
    issues.push("'base-uri' directive missing — base tag injection can hijack relative URLs");
  }

  if (issues.length === 0) return;

  await sdk.findings.create({
    title: `DETECT: CSP Weaknesses (${issues.length} issue${issues.length > 1 ? 's' : ''})`,
    description: `Host: ${host}\nPath: ${path}\nConfidence: Medium\nCSP (source: ${cspSource}) present but contains weaknesses:\n${issues.map(i => '- ' + i).join('\n')}\nRaw CSP: ${cspValue}\nNext step: Review and tighten the CSP. Remove unsafe-inline/unsafe-eval, restrict script-src origins, add object-src 'none' and base-uri 'self'.\nSkill: ~/.claude/skills/csp-bypass/`,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
