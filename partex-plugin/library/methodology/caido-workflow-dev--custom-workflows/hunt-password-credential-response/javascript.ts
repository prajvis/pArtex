/**
 * OpenHunt Detection: Password / Credential in Response
 * ID: hunt-password-credential-response
 * Category: Information Disclosure
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/account-takeover/, ~/.claude/skills/api-key-leaks/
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
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respBody = response.getBody()?.toText() ?? '';
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Body size guard
  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Only check successful responses with content
  if (code < 200 || code >= 400 || respBody.length === 0) return;

  // Skip binary content types
  if (contentType.includes('image/') || contentType.includes('font/') || contentType.includes('audio/') || contentType.includes('video/')) return;

  // --- Documentation / tutorial page detection ---
  const pathLower = path.toLowerCase();
  const isDocPath = /\/(docs?|documentation|api-?docs|guide|tutorial|getting-?started|quickstart|reference|help|support|learn|blog|changelog|faq|wiki|kb|knowledge|how-?to|example|samples?|readme|setup|install|config)/i.test(pathLower);
  const isDocPage = contentType.includes('text/html') && (
    /<(article|section)[^>]*class="[^"]*doc/i.test(respBody.substring(0, 5000)) ||
    /class="(documentation|docs|api-doc|guide|tutorial|content-body|markdown-body|readme|prose|article-content|help-content|doc-content)"/i.test(respBody.substring(0, 5000)) ||
    /<title>[^<]*(Documentation|Docs|Guide|Tutorial|API Reference|Getting Started|How to|Setup|README)/i.test(respBody.substring(0, 2000))
  );

  // Helper: check if a match at a given index is inside a code example
  function isCodeContext(body, idx) {
    const before = body.substring(Math.max(0, idx - 500), idx);
    const lastPre = before.lastIndexOf('<pre');
    const lastPreClose = before.lastIndexOf('</pre');
    const lastCode = before.lastIndexOf('<code');
    const lastCodeClose = before.lastIndexOf('</code');
    if (lastPre > lastPreClose) return true;
    if (lastCode > lastCodeClose) return true;
    const fences = (before.match(/```/g) || []).length;
    if (fences % 2 === 1) return true;
    return false;
  }

  // Helper: check if surrounding text has documentation indicators
  function hasDocContext(body, idx, matchLen) {
    const ctx = body.substring(Math.max(0, idx - 200), Math.min(body.length, idx + matchLen + 200)).toLowerCase();
    return /\b(example|sample|tutorial|demo|placeholder|test|your.?key|replace|dummy|documentation|guide|how.?to|configure|setup|config|step \d|instruction|snippet|template)\b/.test(ctx);
  }

  // Placeholder values that look like keys but are examples
  const placeholderRe = /EXAMPLE|xxxx|YOUR_|placeholder|dummy|sample|test_?key|fake|changeme|replace.?with|insert.?your|<your|0{8,}|1{8,}/i;

  const findings = [];

  // --- Detection 1: Password/secret fields in JSON-like content (any text response) ---
  {
    const credFieldRe = /"(password|passwd|pass_word|secret|private_key|privateKey|credentials|apiKey|api_key|apiSecret|api_secret|secret_key|secretKey|access_token|refresh_token|auth_token|token_secret|client_secret|encryption_key|encryptionKey|master_key|masterKey)"\s*:\s*"[^"]{2,}"/i;
    const match = respBody.match(credFieldRe);
    if (match) {
      const fieldName = match[1];
      // Skip if value looks like a placeholder
      const fullFieldMatch = respBody.match(new RegExp(`"${fieldName}"\\s*:\\s*"([^"]{2,})"`));
      const isPlaceholder = fullFieldMatch && placeholderRe.test(fullFieldMatch[1]);
      // Skip if on a documentation page inside a code block or with doc context
      const isDocExample = (isDocPath || isDocPage) && (isCodeContext(respBody, match.index) || hasDocContext(respBody, match.index, match[0].length));

      if (!isPlaceholder && !isDocExample) {
        // Redact the actual value for the finding
        const contextMatch = respBody.match(new RegExp(`"${fieldName}"\\s*:\\s*"[^"]{0,3}`));
        findings.push({
          slug: 'credential-field',
          title: 'DETECT: Credential Field in Response',
          detail: `Credential field "${fieldName}" with non-empty value found in response body\nContext: ${contextMatch ? contextMatch[0] + '...' : match[0].substring(0, 60) + '...'}\nSensitive credentials should never be returned in API responses`,
        });
      }
    }
  }

  // --- Detection 2: PEM private key headers ---
  const pemRe = /-----BEGIN (RSA PRIVATE KEY|PRIVATE KEY|EC PRIVATE KEY|DSA PRIVATE KEY|OPENSSH PRIVATE KEY)-----/;
  const pemMatch = respBody.match(pemRe);
  if (pemMatch) {
    // PEM keys in doc pages inside code blocks are examples
    const pemIsDoc = (isDocPath || isDocPage) && isCodeContext(respBody, pemMatch.index);
    if (!pemIsDoc) {
      findings.push({
        slug: 'pem-private-key',
        title: 'DETECT: Private Key in Response',
        detail: `PEM private key header found: ${pemMatch[0]}\nPath: ${path}\nPrivate key exposure allows impersonation, TLS MITM, and signing forgery`,
      });
    }
  }

  // --- Detection 3: PEM certificate (lower severity but still notable) ---
  if (/-----BEGIN CERTIFICATE-----/.test(respBody) && !pemMatch) {
    // Skip certificates on doc pages (common in TLS/SSL setup guides)
    if (!(isDocPath || isDocPage)) {
      findings.push({
        slug: 'pem-certificate',
        title: 'DETECT: Certificate in Response',
        detail: `PEM certificate found in response body\nPath: ${path}\nCertificate exposure reveals infrastructure details — check if private key is also accessible`,
      });
    }
  }

  // --- Detection 4: Database connection strings ---
  const dbConnRe = /(mongodb(\+srv)?:\/\/[^\s"']{5,}|mysql:\/\/[^\s"']{5,}|postgres(ql)?:\/\/[^\s"']{5,}|redis:\/\/[^\s"']{5,}|jdbc:[a-z]+:\/\/[^\s"']{5,})/i;
  const dbMatch = respBody.match(dbConnRe);
  if (dbMatch) {
    const connStr = dbMatch[1];
    // Skip example connection strings on doc pages
    const dbIsDoc = (isDocPath || isDocPage) && (isCodeContext(respBody, dbMatch.index) || hasDocContext(respBody, dbMatch.index, dbMatch[0].length));
    // Skip if host part is localhost/example.com/placeholder
    const dbIsExample = /localhost|127\.0\.0\.1|example\.com|your[_-]?host|HOSTNAME|db[_-]?host/i.test(connStr);
    if (!dbIsDoc && !dbIsExample) {
      // Redact credentials in connection string for display
      const redacted = connStr.replace(/:\/\/([^:]+):([^@]+)@/, '://***:***@');
      findings.push({
        slug: 'db-connection-string',
        title: 'DETECT: Database Connection String in Response',
        detail: `Database connection string found: ${redacted.substring(0, 100)}\nPath: ${path}\nConnection strings expose database type, host, port, and potentially credentials`,
      });
    }
  }

  // --- Detection 5: AWS access key patterns ---
  const awsKeyRe = /\b(AKIA[0-9A-Z]{16})\b/;
  const awsKeyMatch = respBody.match(awsKeyRe);
  if (awsKeyMatch) {
    const awsIsDoc = (isDocPath || isDocPage) && (isCodeContext(respBody, awsKeyMatch.index) || hasDocContext(respBody, awsKeyMatch.index, awsKeyMatch[0].length));
    if (!awsIsDoc) {
      findings.push({
        slug: 'aws-access-key',
        title: 'DETECT: AWS Access Key in Response',
        detail: `AWS access key ID found: ${awsKeyMatch[1].substring(0, 8)}...\nPath: ${path}\nAWS access keys grant API access — check for corresponding secret key and test permissions with enumerate-iam`,
      });
    }
  }

  // --- Detection 6: AWS secret access key ---
  const awsSecretRe = /aws_secret_access_key\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})["']?/i;
  const awsSecretMatch = respBody.match(awsSecretRe);
  if (awsSecretMatch) {
    const awsSecIsDoc = (isDocPath || isDocPage) && (isCodeContext(respBody, awsSecretMatch.index) || hasDocContext(respBody, awsSecretMatch.index, awsSecretMatch[0].length));
    if (!awsSecIsDoc) {
      findings.push({
        slug: 'aws-secret-key',
        title: 'DETECT: AWS Secret Access Key in Response',
        detail: `AWS secret access key pattern found in response\nPath: ${path}\nFull AWS credential exposure — immediate risk of account compromise`,
      });
    }
  }

  // --- Detection 7: Password hash patterns ---
  const hashRe = /(\$2[aby]\$[0-9]{2}\$[A-Za-z0-9./]{53}|\$6\$[A-Za-z0-9./]+\$[A-Za-z0-9./]{86}|\$5\$[A-Za-z0-9./]+\$[A-Za-z0-9./]{43})/;
  const hashMatch = respBody.match(hashRe);
  if (hashMatch) {
    findings.push({
      slug: 'password-hash',
      title: 'DETECT: Password Hash in Response',
      detail: `Password hash found in response: ${hashMatch[1].substring(0, 20)}...\nPath: ${path}\nPassword hashes can be cracked offline — bcrypt, SHA-256 crypt, or SHA-512 crypt detected`,
    });
  }

  // --- Detection 8: Firebase config with API key ---
  const firebaseRe = /["']?apiKey["']?\s*[=:]\s*["']AIza[A-Za-z0-9_-]{35}["']/;
  const firebaseMatch = respBody.match(firebaseRe);
  if (firebaseMatch && /firebase/i.test(respBody)) {
    const fbIsDoc = (isDocPath || isDocPage) && (isCodeContext(respBody, firebaseMatch.index) || hasDocContext(respBody, firebaseMatch.index, firebaseMatch[0].length));
    if (!fbIsDoc) {
      findings.push({
        slug: 'firebase-config',
        title: 'DETECT: Firebase Config with API Key',
        detail: `Firebase configuration with API key found in response\nPath: ${path}\nTest for misconfigured Firestore/RTDB rules, auth domain takeover, and cloud function enumeration`,
      });
    }
  }

  // --- Detection 9: Generic high-entropy secrets in common key patterns ---
  const genericSecretRe = /"(smtp_password|db_password|database_password|jwt_secret|jwt_key|signing_key|webhook_secret|github_token|gitlab_token|slack_token|stripe_sk|twilio_auth)"\s*:\s*"[^"]{8,}"/i;
  const genericMatch = respBody.match(genericSecretRe);
  if (genericMatch) {
    const genIsDoc = (isDocPath || isDocPage) && (isCodeContext(respBody, genericMatch.index) || hasDocContext(respBody, genericMatch.index, genericMatch[0].length));
    const genIsPlaceholder = placeholderRe.test(genericMatch[0]);
    if (!genIsDoc && !genIsPlaceholder) {
      findings.push({
        slug: 'generic-secret',
        title: 'DETECT: Secret Value in Response',
        detail: `Secret field "${genericMatch[1]}" with value found in response\nPath: ${path}\nService credentials should never be exposed in API responses`,
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-password-credential-response:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\n${f.detail}\nNext step: Verify credential validity, check for additional exposed endpoints, assess blast radius\nSkill: ~/.claude/skills/account-takeover/, ~/.claude/skills/api-key-leaks/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
