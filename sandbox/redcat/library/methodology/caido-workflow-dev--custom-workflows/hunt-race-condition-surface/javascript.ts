/**
 * OpenHunt Detection: Race Condition Surface
 * ID: hunt-race-condition-surface
 * Category: Access Control
 * Colour: #f59e0b
 * Dedup: per-host-method-path
 * Skill refs: ~/.claude/skills/race-condition/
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
  const method = request.getMethod().toUpperCase();
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());
  const query = (request.getQuery() ?? '').toLowerCase();
  const bodyText = (request.getBody()?.toText() ?? '').toLowerCase();
  const respBody = (response.getBody()?.toText() ?? '').toLowerCase();

  // Only state-changing methods
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) return;

  // Skip static assets
  if (/\.(js|css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|map)$/i.test(path)) return;

  const findings = [];
  const combined = query + '&' + bodyText;

  // Helper: check if a parameter name appears in query string (p=) or JSON body ("p":)
  function hasParam(p) {
    return combined.includes(p + '=') || combined.includes(p + '%') ||
      combined.includes('"' + p + '"') || combined.includes("'" + p + "'");
  }

  // --- Detection 1: Financial parameters ---
  const financialParams = [
    'amount', 'price', 'total', 'balance', 'credits',
    'payment', 'charge', 'refund', 'transfer', 'withdraw', 'deposit'
  ];
  const matchedFinancial = financialParams.filter(hasParam);
  if (matchedFinancial.length > 0) {
    findings.push({
      title: `DETECT: Race Condition Surface — Financial Params (${matchedFinancial.join(', ')})`,
      detail: `Financial parameters detected: ${matchedFinancial.join(', ')}\nConcurrent requests could double-spend or manipulate balances`,
      confidence: 'High',
      slug: 'financial',
    });
  }

  // --- Detection 2: Quantity parameters ---
  const quantityParams = ['quantity', 'qty', 'count', 'seats', 'units', 'limit'];
  const matchedQuantity = quantityParams.filter(hasParam);
  if (matchedQuantity.length > 0) {
    findings.push({
      title: `DETECT: Race Condition Surface — Quantity Params (${matchedQuantity.join(', ')})`,
      detail: `Quantity parameters detected: ${matchedQuantity.join(', ')}\nConcurrent requests could exceed intended quantity limits`,
      confidence: 'Medium',
      slug: 'quantity',
    });
  }

  // --- Detection 3: Redemption parameters ---
  const redemptionParams = [
    'coupon', 'voucher', 'code', 'promo', 'discount',
    'gift_card', 'referral', 'invite_code', 'reward'
  ];
  const matchedRedemption = redemptionParams.filter(hasParam);
  if (matchedRedemption.length > 0) {
    findings.push({
      title: `DETECT: Race Condition Surface — Redemption Params (${matchedRedemption.join(', ')})`,
      detail: `Redemption parameters detected: ${matchedRedemption.join(', ')}\nConcurrent requests could redeem single-use codes multiple times`,
      confidence: 'High',
      slug: 'redemption',
    });
  }

  // --- Detection 4: Auth one-time parameters ---
  const otpParams = ['otp', 'pin', 'totp', 'verify_code', 'confirmation_code', 'mfa_code'];
  const matchedOtp = otpParams.filter(hasParam);
  if (matchedOtp.length > 0) {
    findings.push({
      title: `DETECT: Race Condition Surface — OTP/MFA Params (${matchedOtp.join(', ')})`,
      detail: `One-time auth parameters detected: ${matchedOtp.join(', ')}\nConcurrent requests could brute-force OTP validation before lockout`,
      confidence: 'High',
      slug: 'otp',
    });
  }

  // --- Detection 5: Missing Idempotency-Key on financial endpoint paths ---
  const financialPaths = /\/(pay|checkout|purchase|order|charge|refund|transfer|withdraw|deposit|subscribe|billing|invoice)/i;
  const hasIdempotencyKey = !!(reqHeaders['idempotency-key']?.[0] || reqHeaders['x-idempotency-key']?.[0]);
  if (financialPaths.test(path) && !hasIdempotencyKey) {
    findings.push({
      title: `DETECT: Race Condition Surface — Missing Idempotency-Key`,
      detail: `Financial endpoint path detected: ${path}\nNo Idempotency-Key header present\nWithout idempotency, duplicate submissions may process multiple times`,
      confidence: 'Medium',
      slug: 'idempotency',
    });
  }

  // --- Detection 6: ETag + sensitive params (TOCTOU indicator) ---
  const hasEtag = !!(respHeaders['etag']?.[0]);
  const sensitiveParams = [...financialParams, ...quantityParams, ...redemptionParams];
  const hasSensitiveParam = sensitiveParams.some(hasParam);
  if (hasEtag && hasSensitiveParam) {
    findings.push({
      title: `DETECT: Race Condition Surface — ETag TOCTOU Indicator`,
      detail: `ETag header present: ${respHeaders['etag'][0].substring(0, 80)}\nSensitive parameters in request\nETag-based conditional updates may be vulnerable to TOCTOU race conditions if not atomically enforced`,
      confidence: 'Medium',
      slug: 'toctou',
    });
  }

  // --- Detection 7: Rate limiting headers on race-sensitive endpoints ---
  const rateLimitHeaders = [
    'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset',
    'x-rate-limit-limit', 'x-rate-limit-remaining', 'x-rate-limit-reset',
    'ratelimit-limit', 'ratelimit-remaining', 'ratelimit-reset',
    'retry-after'
  ];
  const presentRateLimitHeaders = rateLimitHeaders.filter(h => respHeaders[h]?.[0]);
  if (presentRateLimitHeaders.length > 0 && hasSensitiveParam) {
    findings.push({
      title: `DETECT: Race Condition Surface — Rate Limiting on Sensitive Endpoint`,
      detail: `Rate limit headers: ${presentRateLimitHeaders.join(', ')}\nRate limiting on race-sensitive endpoints may be bypassable with concurrent requests sent within the same window`,
      confidence: 'Low',
      slug: 'ratelimit',
    });
  }

  // --- Detection 8: Limit enforcement messages in body ---
  const limitPatterns = [
    'already used', 'limit reached', 'quota exceeded',
    'insufficient', 'duplicate', 'only one per'
  ];
  const matchedPatterns = limitPatterns.filter(p => respBody.includes(p));
  if (matchedPatterns.length > 0) {
    findings.push({
      title: `DETECT: Race Condition Surface — Limit Enforcement Message`,
      detail: `Response contains limit enforcement: "${matchedPatterns.join('", "')}"\nServer-side limits detected — test if concurrent requests can bypass these checks before enforcement`,
      confidence: 'Medium',
      slug: 'limitmsg',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-race-condition-surface:${host}:${method}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Send 10-20 concurrent requests using turbo-intruder or single-packet attack to test for race conditions\nSkill: ~/.claude/skills/race-condition/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
