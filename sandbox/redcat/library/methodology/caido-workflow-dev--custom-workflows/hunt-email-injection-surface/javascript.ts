/**
 * OpenHunt Detection: Email Injection Surface
 * ID: hunt-email-injection-surface
 * Category: Injection
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/email-injection/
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
  const query = request.getQuery() ?? '';
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqBody = request.getBody()?.toText() ?? '';
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  // Skip binary content types
  if (
    respContentType.includes('image/') ||
    respContentType.includes('audio/') ||
    respContentType.includes('video/') ||
    respContentType.includes('font/')
  ) return;

  const findings = [];
  const fullInput = (query ? '?' + query : '') + ' ' + reqBody;

  // --- Detection 1: SMTP header injection indicators in request ---
  const smtpHeaderInjectionRe = /(%0[dD]%0[aA]|%0[aA])\s*(Bcc|Cc|From|Subject|Reply-To|To)\s*:/i;
  if (smtpHeaderInjectionRe.test(fullInput)) {
    findings.push({
      title: 'DETECT: SMTP Header Injection Attempt in Request',
      detail: `Request contains CRLF/LF sequences followed by SMTP header names (Bcc, Cc, From, Subject, Reply-To)\nThis indicates an attempt to inject additional email headers\nTest with: email=victim%40test.com%0d%0aBcc:attacker%40evil.com`,
      confidence: 'High',
      slug: 'SmtpHeaderInj',
    });
  }

  // --- Detection 2: Email-triggering endpoints ---
  const emailEndpointRe = /\/(invite|register|signup|contact|notify|subscribe|forgot|share|send-?email|feedback|referral|reset-?password|verify|welcome|newsletter|unsubscribe|opt-?in)/i;
  if (emailEndpointRe.test(path)) {
    // Only flag POST/PUT requests or responses indicating email functionality
    const hasEmailParam = /\b(email|to|recipient|mail_to|send_to|from|reply_to|subject|message|body)\b/i.test(fullInput);
    if ((method === 'POST' || method === 'PUT') && hasEmailParam) {
      findings.push({
        title: 'DETECT: Email-Triggering Endpoint',
        detail: `Path ${path} is an email-triggering endpoint with email-related parameters\nMethod: ${method}\nTest for header injection via email parameter: victim@test.com%0d%0aBcc:attacker@evil.com\nTest for HTML injection in email body if HTML emails are sent`,
        confidence: 'Medium',
        slug: 'EmailEndpoint',
      });
    }
  }

  // --- Detection 3: HTML tag probes in email requests ---
  if (emailEndpointRe.test(path) && (method === 'POST' || method === 'PUT')) {
    const htmlTagProbeRe = /<(?:b|i|img|iframe|a\s+href|meta\s+http-equiv|script|style|link|body|html)\b/i;
    if (htmlTagProbeRe.test(reqBody)) {
      findings.push({
        title: 'DETECT: HTML Tags in Email Request Body',
        detail: `Request to email endpoint contains HTML tags in the body\nIf the application sends HTML emails, injected tags may render in the recipient's email client\nTest with: <img src=https://attacker.com/track> for email tracking or <a href=https://evil.com>Click</a> for phishing`,
        confidence: 'Medium',
        slug: 'HtmlEmailInj',
      });
    }
  }

  // --- Detection 4: MX/SMTP server references in response ---
  const mxPatterns = [
    { re: /iphmx\.com/i, label: 'iphmx.com (Cisco IronPort MX)' },
    { re: /smtp\.office365\.com/i, label: 'smtp.office365.com (Microsoft 365)' },
    { re: /protection\.outlook\.com/i, label: 'protection.outlook.com (Microsoft EOP)' },
    { re: /aspmx\.l\.google\.com/i, label: 'aspmx.l.google.com (Google Workspace MX)' },
    { re: /smtp\.sendgrid\.net/i, label: 'smtp.sendgrid.net (SendGrid)' },
    { re: /smtp\.mailgun\.org/i, label: 'smtp.mailgun.org (Mailgun)' },
    { re: /smtp\.amazonaws\.com/i, label: 'smtp.amazonaws.com (Amazon SES)' },
    { re: /mimecast\.com/i, label: 'mimecast.com (Mimecast gateway)' },
  ];

  const leakedMx = [];
  for (const { re, label } of mxPatterns) {
    if (re.test(respBody)) {
      leakedMx.push(label);
    }
  }

  if (leakedMx.length > 0) {
    findings.push({
      title: 'DETECT: Mail Infrastructure Leaked in Response',
      detail: `Response exposes mail server references:\n${leakedMx.map(m => '- ' + m).join('\n')}\nKnowing the mail infrastructure aids targeted phishing, SPF/DKIM bypass, and mail relay abuse`,
      confidence: 'Low',
      slug: 'MxLeak',
    });
  }

  // --- Detection 5: Email-sending POST endpoints with mail parameters ---
  if (method === 'POST') {
    const mailParamRe = /\b(smtp|mail|send_email|sendmail|send_message|mailer|email_body|email_subject|mail_from|mail_to)\b/i;
    if (mailParamRe.test(fullInput)) {
      findings.push({
        title: 'DETECT: Email-Sending POST with Mail Parameters',
        detail: `POST request contains mail-related parameters (smtp, mail, sendmail, etc.)\nThis endpoint likely triggers email sending\nTest for: SMTP header injection, HTML email injection, email spoofing, and mail relay abuse`,
        confidence: 'Medium',
        slug: 'MailPostParam',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-email-injection-surface:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nSkill: ~/.claude/skills/email-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
