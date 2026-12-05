/**
 * OpenHunt Detection: Sensitive Data Sniffer
 * ID: hunt-sensitive-data-sniffer
 * Category: Information Disclosure
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/server-side-request-forgery/
 * Community overlap: leakz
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

  // --- Documentation / tutorial page detection ---
  const pathLower = path.toLowerCase();
  const isDocPath = /\/(docs?|documentation|api-?docs|guide|tutorial|getting-?started|quickstart|reference|help|support|learn|blog|changelog|faq|wiki|kb|knowledge|how-?to|example|samples?|readme|setup|install|config)/i.test(pathLower);
  const isDocPage = contentType.includes('text/html') && (
    /<(article|section)[^>]*class="[^"]*doc/i.test(respBody.substring(0, 5000)) ||
    /class="(documentation|docs|api-doc|guide|tutorial|content-body|markdown-body|readme|prose|article-content|help-content|doc-content)"/i.test(respBody.substring(0, 5000)) ||
    /<title>[^<]*(Documentation|Docs|Guide|Tutorial|API Reference|Getting Started|How to|Setup|README)/i.test(respBody.substring(0, 2000))
  );
  function isCodeContext(body, idx) {
    const before = body.substring(Math.max(0, idx - 500), idx);
    if (before.lastIndexOf('<pre') > before.lastIndexOf('</pre')) return true;
    if (before.lastIndexOf('<code') > before.lastIndexOf('</code')) return true;
    if (((before.match(/```/g) || []).length) % 2 === 1) return true;
    return false;
  }
  function hasDocContext(body, idx, len) {
    const ctx = body.substring(Math.max(0, idx - 200), Math.min(body.length, idx + len + 200)).toLowerCase();
    return /\b(example|sample|tutorial|demo|placeholder|dummy|documentation|guide|how.?to|configure|setup|config|step \d|instruction|snippet|template)\b/.test(ctx);
  }

  const findings = [];

  // --- Detection 1: db-connection ---
  const dbMatch = respBody.match(/(mysql|postgresql|postgres|mongodb|redis|amqp|mssql):\/\/[^\s'"]{5,100}/i);
  if (dbMatch) {
    const dbIsDoc = (isDocPath || isDocPage) && (isCodeContext(respBody, dbMatch.index) || hasDocContext(respBody, dbMatch.index, dbMatch[0].length));
    const dbIsExample = /localhost|127\.0\.0\.1|example\.com|your[_-]?host/i.test(dbMatch[0]);
    if (!dbIsDoc && !dbIsExample) {
      findings.push({
        slug: 'db-connection',
        title: 'DETECT: Database Connection String Exposed',
        detail: `Connection string: ${dbMatch[0].substring(0, 200)}\nDatabase credentials may be embedded in the URI — extract username, password, host, and database name`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 2: debug-flags (JSON only) ---
  if (contentType.includes('application/json')) {
    const debugFlagPatterns = [
      /"debug"\s*:\s*true/i,
      /"verbose"\s*:\s*true/i,
      /"test_mode"\s*:\s*true/i,
    ];
    for (const re of debugFlagPatterns) {
      const match = re.exec(respBody);
      if (match) {
        findings.push({
          slug: 'debug-flags',
          title: 'DETECT: Debug/Test Flag Enabled in JSON Response',
          detail: `Flag: ${match[0]}\nApplication is running with debug or test flags enabled — may expose verbose errors, bypass auth, or enable test accounts`,
          confidence: 'Medium',
        });
        break;
      }
    }
  }

  // --- Detection 3: aws-account-id ---
  const arnMatch = respBody.match(/arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:/);
  if (arnMatch) {
    findings.push({
      slug: 'aws-account-id',
      title: 'DETECT: AWS Account ID Leaked via ARN',
      detail: `ARN: ${arnMatch[0].substring(0, 200)}\nAWS account ID enables cross-account enumeration, role assumption attempts, and resource discovery`,
      confidence: 'Medium',
    });
  }

  // --- Detection 4: gcp-firebase ---
  const firebasePatterns = [
    { re: /[a-z0-9-]+\.firebaseio\.com/gi, name: 'Firebase Realtime DB' },
    { re: /[a-z0-9-]+\.firebaseapp\.com/gi, name: 'Firebase App' },
    { re: /[a-z0-9-]+\.appspot\.com/gi, name: 'App Engine' },
    { re: /storage\.googleapis\.com/gi, name: 'GCS' },
  ];
  for (const { re, name } of firebasePatterns) {
    const match = re.exec(respBody);
    if (match) {
      // Skip Firebase/GCP references on documentation pages (very common in setup guides)
      const fbIsDoc = (isDocPath || isDocPage) && (isCodeContext(respBody, match.index) || hasDocContext(respBody, match.index, match[0].length));
      if (!fbIsDoc) {
        findings.push({
          slug: 'gcp-firebase',
          title: `DETECT: GCP/Firebase Resource Exposed (${name})`,
          detail: `URL: ${match[0].substring(0, 200)}\nTest for unauthenticated access — Firebase: curl <url>/.json, GCS: check bucket ACLs`,
          confidence: 'Medium',
        });
      }
      break;
    }
  }

  // --- Detection 5: build-artifact ---
  const buildPatterns = [
    { re: /\bjenkins\b/i, name: 'Jenkins' },
    { re: /\bcircleci\b/i, name: 'CircleCI' },
    { re: /\bgithub.actions\b/i, name: 'GitHub Actions' },
    { re: /\bgitlab-ci\b/i, name: 'GitLab CI' },
    { re: /\bDockerfile\b/, name: 'Dockerfile' },
  ];
  if (!(isDocPath || isDocPage)) {
    for (const { re, name } of buildPatterns) {
      const match = re.exec(respBody);
      if (match) {
        findings.push({
          slug: 'build-artifact',
          title: `DETECT: CI/CD Build Reference Exposed (${name})`,
          detail: `Build system: ${name}\nContext: ${respBody.substring(Math.max(0, match.index - 40), match.index + match[0].length + 40).substring(0, 200)}\nBuild artifacts may expose internal repo structure, credentials, and deployment pipelines`,
          confidence: 'Low',
        });
        break;
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-sensitive-data:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Extract and validate exposed credentials. Test cloud resources for misconfigured access controls.\nSkill: ~/.claude/skills/server-side-request-forgery/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
