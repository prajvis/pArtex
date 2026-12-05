/**
 * OpenHunt Detection: Rate Limit Absence
 * ID: hunt-rate-limit-absence
 * Category: Access Control
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/broken-access-control/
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
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());

  // Only POST requests
  if (method !== 'POST') return;

  // Match path against auth-sensitive patterns
  const authPatterns = /\/(login|signin|sign-in|authenticate|password|forgot|reset|otp|mfa|2fa|verify|confirm|register|signup|sign-up|send-otp|send-code|resend)(\/|$|\?)/i;
  if (!authPatterns.test(path)) return;

  // If 429 status, rate limiting exists — don't flag
  if (code === 429) return;

  // Check for rate limit headers
  const rateLimitHeaders = [
    'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset',
    'x-rate-limit-limit', 'x-rate-limit-remaining', 'x-rate-limit-reset',
    'ratelimit-limit', 'ratelimit-remaining', 'ratelimit-reset',
    'retry-after'
  ];
  const presentHeaders = rateLimitHeaders.filter(h => respHeaders[h]?.[0]);

  // If rate limit headers are present, rate limiting exists — don't flag
  if (presentHeaders.length > 0) return;

  // No rate limiting detected on an auth-sensitive endpoint
  const dedupeKey = `detect:hunt-rate-limit-absence:${host}:${path}`;

  await sdk.findings.create({
    title: `DETECT: Rate Limit Absence (${path.substring(0, 60)})`,
    description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: Medium\nAuth-sensitive endpoint detected without rate limiting indicators\nNo 429 status code returned\nNo rate limit headers present (X-RateLimit-*, RateLimit-*, Retry-After)\nNext step: Send 50-100 rapid requests to confirm absence of rate limiting and test for credential stuffing or brute-force viability\nSkill: ~/.claude/skills/broken-access-control/`,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
