/**
 * OpenHunt Detection: Insecure Randomness in JavaScript
 * ID: hunt-insecure-randomness
 * Category: Miscellaneous High-Value
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/insecure-randomness/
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

  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only scan JavaScript responses
  if (!contentType.includes('javascript') && !contentType.includes('ecmascript')) return;

  const host = request.getHost();
  const path = request.getPath();
  const respBody = response.getBody()?.toText() ?? '';

  if (!respBody) return;

  // Skip if Math.random is not present at all
  if (!respBody.includes('Math.random')) return;

  const securityWords = /(token|session|csrf|nonce|secret|key|auth|password|salt|hash|uuid|guid)/i;
  const animationWords = /\b(animation|animate|color|colour|position|particle|canvas|draw|render|opacity|translate|rotate|easing|transition|sprite|pixel|gradient)\b/i;

  const findings = [];

  // --- Detection 1 & 2: Math.random() near security-sensitive context ---
  const mathRandomRe = /Math\.random\s*\(\s*\)/g;
  let match;
  while ((match = mathRandomRe.exec(respBody)) !== null) {
    const start = Math.max(0, match.index - 200);
    const end = Math.min(respBody.length, match.index + match[0].length + 200);
    const context = respBody.substring(start, end);

    // Check for security words in the 200-char window
    const secMatch = securityWords.exec(context);
    if (!secMatch) continue;

    // Skip if animation/UI words dominate without security context
    const animMatch = animationWords.exec(context);
    if (animMatch && !securityWords.test(context)) continue;

    // Extract display snippet: 100 chars before + 100 after
    const snippetStart = Math.max(0, match.index - 100);
    const snippetEnd = Math.min(respBody.length, match.index + match[0].length + 100);
    const snippet = respBody.substring(snippetStart, snippetEnd);

    // Check for weak patterns (higher signal)
    const isWeakPattern = /Math\.random\(\)\.toString\(36\)/.test(context)
      || /Math\.floor\(Math\.random\(/.test(context);

    findings.push({
      title: `DETECT: Insecure Randomness (Math.random near "${secMatch[1]}")`,
      detail: `Math.random() used within proximity of security-sensitive keyword "${secMatch[1]}"\n${isWeakPattern ? 'Weak pattern detected (toString(36) or Math.floor for token generation)\n' : ''}Snippet: ${snippet.replace(/\n/g, ' ').substring(0, 300)}`,
      confidence: isWeakPattern ? 'High' : 'Medium',
    });

    // One finding per file is sufficient
    break;
  }

  if (findings.length === 0) return;

  // --- Confidence boost: check if secure alternative is absent ---
  const hasSecureAlternative = respBody.includes('crypto.getRandomValues')
    || respBody.includes('crypto.randomUUID');

  if (hasSecureAlternative) {
    // Downgrade confidence — file uses secure APIs elsewhere, Math.random may be intentional for non-security use
    for (const f of findings) {
      if (f.confidence === 'High') f.confidence = 'Medium';
      else if (f.confidence === 'Medium') f.confidence = 'Low';
      f.detail += '\nNote: crypto.getRandomValues or crypto.randomUUID found elsewhere in the same file — verify that Math.random is not used for the security-sensitive path';
    }
  } else {
    for (const f of findings) {
      f.detail += '\nNo crypto.getRandomValues or crypto.randomUUID found in this file — no secure CSPRNG alternative is present';
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-insecure-randomness:${host}:${path}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Review the JavaScript source to confirm Math.random() is used for security-sensitive token/nonce generation. Math.random() is not cryptographically secure — its output is predictable and can be reconstructed from observed values.\nSkill: ~/.claude/skills/insecure-randomness/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
