/**
 * OpenHunt Detection: Account Takeover Surface
 * ID: hunt-account-takeover-surface
 * Category: Authentication
 * Colour: #a855f7
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/account-takeover/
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
  const respHeaders = lowerHeaders(response.getHeaders());
  const reqHeaders = lowerHeaders(request.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip binary content types
  if (
    contentType.includes('image/') ||
    contentType.includes('font/') ||
    contentType.includes('audio/') ||
    contentType.includes('video/') ||
    contentType.includes('application/octet-stream') ||
    contentType.includes('application/zip') ||
    contentType.includes('application/pdf')
  ) return;

  const respBody = response.getBody()?.toText() ?? '';
  const reqBody = request.getBody()?.toText() ?? '';
  const pathLower = path.toLowerCase();

  const findings = [];

  // --- Detection 1: Token leaked in response body ---
  if (respBody.length > 0 && (contentType.includes('json') || contentType.includes('html'))) {
    const tokenFields = [
      'reset_token', 'resetToken', 'passwordResetToken', 'password_reset_token',
      'verification_token', 'verificationToken', 'email_token', 'emailToken',
      'otp_code', 'otpCode', 'verificationCode', 'verification_code',
      'resetCode', 'reset_code', 'confirmationToken', 'confirmation_token',
      'magic_link_token', 'magicLinkToken', 'invite_token', 'inviteToken'
    ];
    const foundTokens = [];
    for (const field of tokenFields) {
      const regex = new RegExp(`"${field}"\\s*:\\s*"[^"]{4,}"`, 'i');
      if (regex.test(respBody)) {
        foundTokens.push(field);
      }
    }
    if (foundTokens.length > 0) {
      findings.push({
        title: `DETECT: Auth Token Leaked in Response`,
        detail: `Token fields exposed: ${foundTokens.join(', ')}\nSensitive authentication tokens in API responses can enable account takeover — check if these tokens are accessible to other users or via IDOR`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 2: API over-exposure of secrets ---
  if (contentType.includes('json') && respBody.length > 0) {
    const secretFields = [
      'password_hash', 'passwordHash', 'hashed_password', 'hashedPassword',
      'secret_key', 'secretKey', 'api_secret', 'apiSecret',
      'private_key', 'privateKey', 'salt', 'password_salt',
      'totp_secret', 'totpSecret', 'recovery_codes', 'recoveryCodes'
    ];
    const foundSecrets = [];
    for (const field of secretFields) {
      if (respBody.includes(`"${field}"`)) {
        foundSecrets.push(field);
      }
    }
    if (foundSecrets.length > 0) {
      findings.push({
        title: 'DETECT: Secret/Hash Fields Exposed in API Response',
        detail: `Secret fields: ${foundSecrets.join(', ')}\nCritical authentication material exposed in response — password hashes can be cracked offline, API secrets enable direct impersonation`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 3: Host header reflection on reset flows ---
  const resetPaths = ['/reset', '/forgot', '/recover', '/password-reset', '/forgot-password', '/account/reset'];
  const isResetPath = resetPaths.some(p => pathLower.includes(p));
  if (isResetPath && respBody.length > 0) {
    const xfh = reqHeaders['x-forwarded-host']?.[0];
    if (xfh && respBody.includes(xfh)) {
      findings.push({
        title: 'DETECT: Host Header Reflected in Password Reset',
        detail: `X-Forwarded-Host: ${xfh}\nReflected in response body on reset path: ${path}\nHost header injection on password reset flows can redirect reset links to attacker-controlled domains`,
        confidence: 'High',
      });
    }
    // Also check if Host header value appears in links
    const hostHeader = reqHeaders['host']?.[0] ?? host;
    const linkRegex = /https?:\/\/[^"'\s<>]+(?:reset|token|verify)[^"'\s<>]*/gi;
    const links = respBody.match(linkRegex) ?? [];
    for (const link of links.slice(0, 5)) {
      if (link.includes(hostHeader)) {
        // This is expected — but flag if we see a different host
        break;
      }
    }
  }

  // --- Detection 4: Weak session cookie flags on auth paths ---
  const authPaths = ['/login', '/signin', '/sign-in', '/auth', '/session', '/token', '/oauth', '/sso'];
  const isAuthPath = authPaths.some(p => pathLower.includes(p));
  if (isAuthPath && code >= 200 && code < 400) {
    const setCookies = respHeaders['set-cookie'] ?? [];
    const authCookieNames = /session|auth|token|jwt|sid|access|refresh|remember/i;
    for (const cookie of setCookies) {
      const cookieName = cookie.split('=')[0]?.trim() ?? '';
      if (authCookieNames.test(cookieName)) {
        const cookieLower = cookie.toLowerCase();
        const issues = [];
        if (!cookieLower.includes('secure')) issues.push('missing Secure flag');
        if (!cookieLower.includes('httponly')) issues.push('missing HttpOnly flag');
        if (!cookieLower.includes('samesite')) issues.push('missing SameSite attribute');
        if (issues.length > 0) {
          findings.push({
            title: `DETECT: Weak Auth Cookie Flags (${cookieName})`,
            detail: `Cookie: ${cookieName}\nIssues: ${issues.join(', ')}\nPath: ${path}\nWeak cookie flags on authentication cookies increase risk of session hijacking via XSS or CSRF`,
            confidence: 'Medium',
          });
          break; // One finding per response
        }
      }
    }
  }

  // --- Detection 5: CSRF missing on auth-sensitive actions ---
  const csrfPaths = [
    '/change-email', '/change-password', '/update-email', '/account/update',
    '/account/delete', '/account/close', '/update-password', '/email/change',
    '/password/change', '/profile/update', '/settings/security'
  ];
  const isCsrfPath = csrfPaths.some(p => pathLower.includes(p));
  if (isCsrfPath && method === 'POST' && reqBody.length > 0) {
    const hasCsrfToken = /csrf|_token|csrfmiddlewaretoken|authenticity_token|__RequestVerificationToken/i.test(reqBody);
    const hasCsrfHeader = !!(reqHeaders['x-csrf-token']?.[0] || reqHeaders['x-xsrf-token']?.[0]);
    if (!hasCsrfToken && !hasCsrfHeader) {
      findings.push({
        title: 'DETECT: CSRF Protection Missing on Auth Action',
        detail: `Path: ${path}\nMethod: POST\nNo CSRF token found in request body or headers\nAccount modification endpoint without CSRF protection may allow cross-site attacks to change email/password`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 6: Reset parameter pollution ---
  if (isResetPath && method === 'POST' && reqBody.length > 0) {
    // Check for duplicate email params
    const emailMatches = reqBody.match(/"email"/gi) ?? [];
    if (emailMatches.length > 1) {
      findings.push({
        title: 'DETECT: Duplicate Email in Password Reset Request',
        detail: `Path: ${path}\nMultiple "email" fields detected in request body\nParameter pollution on reset endpoints can send reset tokens to attacker-controlled addresses`,
        confidence: 'High',
      });
    }
    // Check for cc/bcc injection
    if (/cc[=:]|bcc[=:]|%0a|%0d/i.test(reqBody)) {
      findings.push({
        title: 'DETECT: Email Header Injection in Reset Request',
        detail: `Path: ${path}\nPotential CC/BCC injection or CRLF sequences in reset request body\nEmail header injection can copy reset tokens to attacker mailboxes`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 7: Invitation/linking flows ---
  const invitePaths = [
    '/invite', '/invitation', '/join', '/team', '/link-account',
    '/link', '/connect-account', '/merge-account', '/associate'
  ];
  const matchedInvite = invitePaths.filter(p => pathLower.includes(p));
  if (matchedInvite.length > 0 && code >= 200 && code < 400) {
    const hasToken = /token|invite_code|invitation_code|join_code/i.test(reqBody) ||
                     /token|invite_code|invitation_code|join_code/i.test(request.getQuery() ?? '');
    if (hasToken) {
      findings.push({
        title: 'DETECT: Invitation/Account Linking Flow',
        detail: `Path: ${path}\nMatched patterns: ${matchedInvite.join(', ')}\nInvitation tokens detected in request\nInvite/linking flows are ATO vectors — test token reuse, brute force, and whether expired tokens are still accepted`,
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-ato-surface:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Test for account takeover by exploiting the identified weakness — token theft, CSRF on auth actions, or host header poisoning\nSkill: ~/.claude/skills/account-takeover/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
