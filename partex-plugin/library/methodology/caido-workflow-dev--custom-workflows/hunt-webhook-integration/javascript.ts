/**
 * OpenHunt Detection: Webhook Integration Surface
 * ID: hunt-webhook-integration
 * Category: Miscellaneous High-Value
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/server-side-request-forgery/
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
  const contentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  const findings = [];

  // --- Path A: Webhook parameters in requests (POST/PUT/PATCH only) ---
  if (['POST', 'PUT', 'PATCH'].includes(method)) {
    const webhookParamNames = new Set([
      'webhook', 'webhook_url', 'webhookurl', 'callback', 'callback_url',
      'callbackurl', 'notify_url', 'notifyurl', 'ping_url', 'event_url',
      'post_url', 'status_callback', 'ipn_url', 'return_url',
    ]);

    const checkParam = (name, value, location) => {
      if (!name) return;
      if (webhookParamNames.has(name.toLowerCase())) {
        findings.push({
          title: `DETECT: Webhook Parameter (${name})`,
          detail: `Location: ${location}\nParameter: ${name}=${(value ?? '').substring(0, 200)}\nWebhook/callback parameters accept URLs that the server will contact — test for SSRF by injecting out-of-band interaction URLs`,
          slug: 'webhook-param',
          confidence: 'High',
        });
      }
    };

    // Scan query parameters
    try {
      const params = new URLSearchParams(query);
      for (const [name, value] of params.entries()) {
        checkParam(name, value, 'query');
      }
    } catch (_) {}

    // Scan form-urlencoded body
    if (contentType.includes('application/x-www-form-urlencoded')) {
      try {
        const bodyText = request.getBody()?.toText() ?? '';
        if (bodyText) {
          const params = new URLSearchParams(bodyText);
          for (const [name, value] of params.entries()) {
            checkParam(name, value, 'body.form');
          }
        }
      } catch (_) {}
    }

    // Scan JSON body
    if (contentType.includes('application/json')) {
      try {
        const bodyText = request.getBody()?.toText() ?? '';
        if (bodyText) {
          const json = JSON.parse(bodyText);
          const scanObj = (obj, prefix) => {
            if (!obj || typeof obj !== 'object') return;
            for (const [key, val] of Object.entries(obj)) {
              if (typeof val === 'string') {
                checkParam(key, val, `body.json${prefix ? '.' + prefix : ''}`);
              } else if (typeof val === 'object' && val !== null && !Array.isArray(val)) {
                scanObj(val, prefix ? prefix + '.' + key : key);
              }
            }
          };
          scanObj(json, '');
        }
      } catch (_) {}
    }
  }

  // --- Path B: Third-party service URLs in responses ---
  const servicePatterns = [
    { re: /hooks\.slack\.com\/services\//i, slug: 'slack', name: 'Slack Webhook URL' },
    { re: /discord\.com\/api\/webhooks\//i, slug: 'discord', name: 'Discord Webhook URL' },
    { re: /api\.stripe\.com/i, slug: 'stripe', name: 'Stripe API Endpoint' },
    { re: /paypal\.com\/(cgi-bin|v[12])\//i, slug: 'paypal', name: 'PayPal API Endpoint' },
    { re: /ipn\.paypal\.com/i, slug: 'paypal', name: 'PayPal IPN Endpoint' },
    { re: /api\.sendgrid\.com/i, slug: 'sendgrid', name: 'SendGrid API Endpoint' },
    { re: /api\.mailgun\.net/i, slug: 'mailgun', name: 'Mailgun API Endpoint' },
    { re: /api\.twilio\.com/i, slug: 'twilio', name: 'Twilio API Endpoint' },
    { re: /email\.[a-z0-9-]+\.amazonaws\.com/i, slug: 'aws-ses', name: 'AWS SES Endpoint' },
    { re: /"(webhook|callback|notify|endpoint)_?url"\s*:\s*"https?:\/\//i, slug: 'generic-webhook', name: 'Generic Webhook URL in JSON' },
  ];

  const seenSlugs = new Set();
  for (const { re, slug, name } of servicePatterns) {
    if (seenSlugs.has(slug)) continue;
    const match = re.exec(respBody);
    if (match) {
      seenSlugs.add(slug);
      findings.push({
        title: `DETECT: Third-Party Service URL (${name})`,
        detail: `Match: ${match[0].substring(0, 200)}\nThird-party service endpoint exposed in response body — may contain API keys, webhook secrets, or internal integration details`,
        slug: slug,
        confidence: slug === 'slack' || slug === 'discord' ? 'High' : 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-webhook-integration:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: For webhook params, test SSRF with out-of-band payloads (Collaborator, interactsh). For exposed service URLs, check for leaked API keys or secrets in surrounding context.\nSkill: ~/.claude/skills/server-side-request-forgery/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
