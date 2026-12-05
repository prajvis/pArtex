/**
 * OpenHunt Detection: API Key Detector
 * ID: hunt-api-key-detector
 * Category: Information Disclosure
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/account-takeover/
 * Community overlap: secret-sniffer, leakz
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
  const contentType = (lowerHeaders(response.getHeaders())['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip binary content types
  if (/^(image|audio|video|font)\//.test(contentType)) return;

  const placeholderRe = /EXAMPLE|xxxx|YOUR_|placeholder|dummy|sample|test_?key|fake|changeme|replace.?with|insert.?your|<your|ABCDEF|0{8,}|1{8,}|sk_test_|pk_test_/i;

  // --- Documentation / tutorial page detection ---
  // Skip pages that are docs, tutorials, guides, or code examples showing how to configure keys
  const pathLower = path.toLowerCase();
  const isDocPath = /\/(docs?|documentation|api-?docs|guide|tutorial|getting-?started|quickstart|reference|help|support|learn|blog|changelog|faq|wiki|kb|knowledge|how-?to|example|samples?|readme|setup|install|config)/i.test(pathLower);
  const isDocContent = contentType.includes('text/html') && (
    /<(article|section)[^>]*class="[^"]*doc/i.test(respBody.substring(0, 5000)) ||
    /class="(documentation|docs|api-doc|guide|tutorial|content-body|markdown-body|readme|prose|article-content|help-content|doc-content)"/i.test(respBody.substring(0, 5000)) ||
    /<(pre|code)[^>]*>[\s\S]{0,500}(api_?key|apiKey|secret|token|password)/i.test(respBody) ||
    /\bcurl\s+.*(-H|--header)\s+.*(Authorization|Bearer|X-API-Key)/i.test(respBody) ||
    /<title>[^<]*(Documentation|Docs|Guide|Tutorial|API Reference|Getting Started|How to|Setup|README)/i.test(respBody.substring(0, 2000))
  );

  // Count code block context: if the match is inside <pre>, <code>, or ``` it's likely an example
  function isInsideCodeBlock(body, matchIndex) {
    // Look backwards up to 500 chars for code block opener
    const lookback = body.substring(Math.max(0, matchIndex - 500), matchIndex);
    const lastPre = lookback.lastIndexOf('<pre');
    const lastPreClose = lookback.lastIndexOf('</pre');
    const lastCode = lookback.lastIndexOf('<code');
    const lastCodeClose = lookback.lastIndexOf('</code');
    const lastBacktick = lookback.lastIndexOf('```');
    // If we're inside an unclosed <pre> or <code> tag, it's a code example
    if (lastPre > lastPreClose) return true;
    if (lastCode > lastCodeClose) return true;
    // Count backtick fences — odd number means we're inside one
    const fenceCount = (lookback.match(/```/g) || []).length;
    if (fenceCount % 2 === 1) return true;
    return false;
  }

  const keyPatterns = [
    { name: 'AWS Access Key', re: /(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/ },
    { name: 'GCP API Key', re: /AIza[0-9A-Za-z\-_]{35}/ },
    { name: 'Stripe Key', re: /(sk_live_|sk_test_|pk_live_|pk_test_)[0-9a-zA-Z]{24,}/ },
    { name: 'GitHub Token', re: /(ghp_|gho_|ghu_|ghs_|ghr_)[a-zA-Z0-9]{36}/ },
    { name: 'npm Token', re: /npm_[A-Za-z0-9]{36}/ },
    { name: 'Slack Webhook', re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[a-zA-Z0-9]{24}/ },
    { name: 'Twilio Key', re: /(SK|AC)[a-f0-9]{32}/ },
    { name: 'SendGrid Key', re: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/ },
    { name: 'Mailgun Key', re: /key-[a-zA-Z0-9]{32}/ },
    { name: 'Private Key', re: /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/ },
  ];

  const findings = [];

  for (const { name, re } of keyPatterns) {
    const match = re.exec(respBody);
    if (!match) continue;

    const value = match[0];

    // Skip placeholders and example values
    if (placeholderRe.test(value)) continue;

    // Skip if this is a documentation/tutorial page
    if (isDocPath || isDocContent) {
      // On doc pages, only fire if the key looks real (not in a code block)
      if (isInsideCodeBlock(respBody, match.index)) continue;
      // Check surrounding context for documentation indicators
      const ctx = respBody.substring(Math.max(0, match.index - 200), Math.min(respBody.length, match.index + value.length + 200)).toLowerCase();
      if (/\b(example|sample|tutorial|demo|placeholder|test|your.?key|replace|dummy|documentation|guide|copy.?paste|configure|setup|config|step \d|instruction)\b/.test(ctx)) continue;
    }

    // Mask: first 20 chars + ***
    const masked = value.length > 20 ? value.substring(0, 20) + '***' : value;

    findings.push({
      slug: name.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
      title: `DETECT: ${name} Exposed in Response`,
      detail: `Key type: ${name}\nValue: ${masked}\nExtract and validate the key — test for active credentials with provider-specific enumeration`,
      confidence: 'High',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-api-key:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Validate key with the provider API. Check for privilege escalation and lateral movement.\nSkill: ~/.claude/skills/account-takeover/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
