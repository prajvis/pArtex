/**
 * OpenHunt Detection: MFA / OTP Surface Mapper
 * ID: hunt-mfa-otp-surface-mapper
 * Category: Authentication
 * Colour: #a855f7
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/multi-factor-authentication-bypass/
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

  const host = request.getHost();
  const path = request.getPath();
  const method = request.getMethod();
  const code = response.getCode();
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());
  const reqBody = request.getBody()?.toText() ?? '';
  const respBody = response.getBody()?.toText() ?? '';
  const query = request.getQuery() ?? '';
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Body size guard
  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // --- Detection 1: MFA/OTP endpoint paths ---
  const mfaPathRe = /\/(otp|mfa|2fa|totp|verify|confirm|challenge|backup-code|two-factor|second-factor|one-time-password)(\/|$|\?)/i;
  if (mfaPathRe.test(path)) {
    let confidence = 'Medium';
    if (code >= 200 && code < 300 && (method === 'POST' || method === 'PUT')) confidence = 'High';

    findings.push({
      slug: 'mfa-path',
      title: 'DETECT: MFA/OTP Endpoint Path',
      detail: `MFA/OTP endpoint detected: ${path}\nStatus: ${code}\nMethod: ${method}\nConfidence: ${confidence}\nTest for brute-force susceptibility, rate limiting, and bypass techniques`,
    });
  }

  // --- Detection 2: OTP/MFA parameters in request body ---
  if ((method === 'POST' || method === 'PUT') && reqBody.length > 0) {
    const otpParamRe = /\b(otp|code|pin|totp|mfa_code|mfaCode|verification_code|verificationCode|token|passcode|one_time_password|otpCode|otp_code|twoFactorCode|two_factor_code)=\S/i;
    const otpJsonRe = /"(otp|code|pin|totp|mfa_code|mfaCode|verification_code|verificationCode|token|passcode|one_time_password|otpCode|otp_code|twoFactorCode|two_factor_code)"\s*:\s*["0-9]/i;

    if (otpParamRe.test(reqBody) || otpJsonRe.test(reqBody)) {
      const paramMatch = reqBody.match(otpParamRe) || reqBody.match(otpJsonRe);
      findings.push({
        slug: 'otp-param',
        title: 'DETECT: OTP/MFA Parameter in Request',
        detail: `OTP/MFA parameter in request body: ${paramMatch ? paramMatch[0].substring(0, 60) : 'detected'}\nPath: ${path}\nMethod: ${method}\nBrute-force surface: test if OTP values can be enumerated`,
      });
    }
  }

  // --- Detection 3: MFA-related JSON response flags ---
  if (respContentType.includes('application/json') || respContentType.includes('text/json')) {
    const mfaResponseRe = /"(mfa_required|mfaRequired|two_factor_enabled|twoFactorEnabled|otp_required|otpRequired|mfa_enabled|mfaEnabled|challenge_required|challengeRequired|needs_verification|needsVerification)"\s*:\s*(true|"true"|1)/i;
    const match = respBody.match(mfaResponseRe);
    if (match) {
      findings.push({
        slug: 'mfa-flag',
        title: 'DETECT: MFA Required Flag in Response',
        detail: `MFA flag in JSON response: ${match[0].substring(0, 80)}\nPath: ${path}\nThis confirms MFA is enforced — test for bypass by replaying without MFA step`,
      });
    }
  }

  // --- Detection 4: OTP value leaked in response ---
  if (code >= 200 && code < 300) {
    const otpLeakRe = /"(otp|code|pin|verification_code|verificationCode|otpCode|otp_code)"\s*:\s*"(\d{4,8})"/i;
    const match = respBody.match(otpLeakRe);
    if (match) {
      findings.push({
        slug: 'otp-leak',
        title: 'DETECT: OTP Value Leaked in Response',
        detail: `OTP value disclosed in response: ${match[0].substring(0, 60)}\nPath: ${path}\nSeverity: High — OTP should never be returned in the response body`,
      });
    }
  }

  // --- Detection 5: Missing rate-limit headers on OTP endpoints ---
  if (mfaPathRe.test(path) && method === 'POST' && code >= 200 && code < 500) {
    const hasRateLimit = respHeaders['x-ratelimit-limit']?.[0] ||
      respHeaders['x-ratelimit-remaining']?.[0] ||
      respHeaders['x-rate-limit-limit']?.[0] ||
      respHeaders['retry-after']?.[0] ||
      respHeaders['ratelimit-limit']?.[0];

    if (!hasRateLimit) {
      findings.push({
        slug: 'no-rate-limit',
        title: 'DETECT: No Rate Limiting on MFA Endpoint',
        detail: `MFA endpoint lacks rate-limit headers\nPath: ${path}\nStatus: ${code}\nNo X-RateLimit-* or Retry-After headers detected\nTest for OTP brute-force — 4-6 digit OTPs are feasible to enumerate`,
      });
    }
  }

  // --- Detection 6: SMS OTP phone parameters ---
  if ((method === 'POST' || method === 'PUT') && reqBody.length > 0) {
    const phoneParamRe = /\b(phone_number|phoneNumber|phone|sms_number|smsNumber|mobile|cellphone)=/i;
    const phoneJsonRe = /"(phone_number|phoneNumber|phone|sms_number|smsNumber|mobile|cellphone)"\s*:\s*"/i;

    if ((phoneParamRe.test(reqBody) || phoneJsonRe.test(reqBody)) && mfaPathRe.test(path)) {
      findings.push({
        slug: 'sms-otp',
        title: 'DETECT: SMS OTP Phone Parameter',
        detail: `Phone parameter on MFA endpoint suggests SMS-based OTP\nPath: ${path}\nTest for: SIM-swap susceptibility, phone number IDOR, SMS interception`,
      });
    }
  }

  // --- Detection 7: Pre-MFA session cookie ---
  if (mfaPathRe.test(path) && code >= 200 && code < 300) {
    const setCookie = respHeaders['set-cookie'] ?? [];
    const sessionCookieRe = /\b(session|sess|sid|token|jwt|auth)\b/i;
    for (const cookie of setCookie) {
      if (sessionCookieRe.test(cookie)) {
        findings.push({
          slug: 'pre-mfa-session',
          title: 'DETECT: Session Cookie Before MFA Completion',
          detail: `Session cookie set on MFA endpoint: ${cookie.split(';')[0].substring(0, 60)}\nPath: ${path}\nTest if session is usable before MFA completion (pre-2FA session bypass)`,
        });
        break;
      }
    }
  }

  // --- Detection 8: Cognito/Okta MFA indicators ---
  const fullUrl = `${host}${path}?${query}`;
  if (/cognito-idp\.\S+\.amazonaws\.com/i.test(fullUrl) || /cognito-idp/i.test(reqBody)) {
    const cognitoMfaRe = /SOFTWARE_TOKEN_MFA|SMS_MFA|MFA_SETUP|ChallengeName/i;
    if (cognitoMfaRe.test(respBody) || cognitoMfaRe.test(reqBody)) {
      findings.push({
        slug: 'cognito-mfa',
        title: 'DETECT: AWS Cognito MFA Flow',
        detail: `AWS Cognito MFA challenge detected\nPath: ${path}\nTest for: MFA challenge bypass, session token reuse, SOFTWARE_TOKEN_MFA vs SMS_MFA downgrade`,
      });
    }
  }

  if (/\.okta\.com/i.test(host)) {
    const oktaMfaRe = /\/api\/v1\/(authn\/factors|authn\/verify|factors)/i;
    if (oktaMfaRe.test(path)) {
      findings.push({
        slug: 'okta-mfa',
        title: 'DETECT: Okta MFA Endpoint',
        detail: `Okta MFA endpoint detected: ${path}\nTest for: factor enrollment bypass, push notification fatigue, TOTP window tolerance`,
      });
    }
  }

  // --- Detection 9: OTP resend with user ID (IDOR surface) ---
  if (/resend|re-send/i.test(path) && (method === 'POST' || method === 'PUT')) {
    const userIdRe = /\b(user_id|userId|uid|account_id|accountId)[\s=:"]+\S/i;
    if (userIdRe.test(reqBody) || userIdRe.test(query)) {
      findings.push({
        slug: 'otp-resend-idor',
        title: 'DETECT: OTP Resend with User ID (IDOR)',
        detail: `OTP resend endpoint accepts user identifier\nPath: ${path}\nTest for IDOR: change user_id to trigger OTP for another user's account`,
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-mfa-otp-surface-mapper:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\n${f.detail}\nNext step: Test OTP brute-force, rate limiting, bypass techniques, and session management around MFA flows\nSkill: ~/.claude/skills/multi-factor-authentication-bypass/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
