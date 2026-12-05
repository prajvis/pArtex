/**
 * OpenHunt Detection: Account Registration Surface
 * ID: hunt-account-registration-surface
 * Category: Authentication
 * Colour: #a855f7
 * Dedup: per-host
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

/**
 * Registration-related path segments.
 * Matches common URL patterns for signup/registration endpoints.
 */
const REGISTRATION_PATH_PATTERNS = [
  /\/(register|signup|sign-up|sign_up|create[_-]?account|join|enroll|enrollment|onboarding|get[_-]?started)/i,
  /\/account\/new/i,
  /\/accounts\/create/i,
  /\/user\/new/i,
  /\/users\/create/i,
  /\/auth\/register/i,
  /\/auth\/signup/i,
  /\/membership\/join/i,
  /\/oauth2?\/authorize/i,
  /\/connect\/authorize/i,
];

/**
 * Login-related path segments for identifying login pages
 * that may link to registration.
 */
const LOGIN_PATH_PATTERNS = [
  /\/(login|signin|sign-in|sign_in|log-in|log_in|auth|authenticate|sso)/i,
  /\/account\/login/i,
  /\/user\/login/i,
  /\/session\/new/i,
];

/**
 * Keywords in HTML body that strongly indicate a registration page.
 * Checked against lowercase body text.
 */
const REGISTRATION_BODY_KEYWORDS = [
  'create an account',
  'create your account',
  'create account',
  'sign up',
  'signup',
  'register now',
  'register for',
  'join now',
  'join for free',
  'join us',
  'get started',
  'start your free',
  'create your free',
  'open an account',
  'new account',
  'create a new account',
  'start free trial',
  'try for free',
  'sign up for free',
  'register for free',
  'continue with google',
  'continue with facebook',
  'continue with apple',
  'continue with microsoft',
  'continue with github',
  'sign up with google',
  'sign up with facebook',
  'sign up with apple',
  'log in with google',
  'sign in with google',
  'sign in with facebook',
  'sign in with apple',
];

/**
 * HTML patterns that indicate registration form fields.
 */
const REGISTRATION_FORM_PATTERNS = [
  // Password confirmation field (strong signal)
  /name\s*=\s*["'](password[_-]?confirm|confirm[_-]?password|password2|pass_confirm|repassword|re-password|repeat[_-]?password)["']/i,
  // Registration-specific input names
  /name\s*=\s*["'](register|signup|sign_up|create_account)["']/i,
  // Form action pointing to registration
  /action\s*=\s*["'][^"']*\/(register|signup|sign-up|sign_up|create[_-]?account|join|enroll)[^"']*["']/i,
  // Submit button with registration text
  /(value|aria-label)\s*=\s*["'](sign\s*up|register|create\s*account|join\s*now|get\s*started)["']/i,
];

/**
 * OAuth / social login patterns that indicate self-registration via third-party identity providers.
 * These buttons typically allow account creation without a traditional registration form.
 */
const OAUTH_REGISTRATION_PATTERNS = [
  // OAuth authorization URLs in links/buttons
  /href\s*=\s*["'][^"']*\/oauth2?\/authorize[^"']*["']/i,
  /href\s*=\s*["'][^"']*accounts\.google\.com\/o\/oauth2[^"']*["']/i,
  /href\s*=\s*["'][^"']*facebook\.com\/v?\d*\.?\d*\/dialog\/oauth[^"']*["']/i,
  /href\s*=\s*["'][^"']*github\.com\/login\/oauth\/authorize[^"']*["']/i,
  /href\s*=\s*["'][^"']*login\.microsoftonline\.com[^"']*\/oauth2[^"']*["']/i,
  /href\s*=\s*["'][^"']*appleid\.apple\.com\/auth\/authorize[^"']*["']/i,
  // Common OAuth/social login button classes and data attributes
  /class\s*=\s*["'][^"']*(?:social[_-]?login|oauth[_-]?btn|sso[_-]?button|google[_-]?sign[_-]?in|fb[_-]?login|github[_-]?login)[^"']*["']/i,
  // Google Sign-In SDK integration
  /(?:data-callback|data-client_id)\s*=\s*["'][^"']+\.apps\.googleusercontent\.com["']/i,
  /accounts\.google\.com\/gsi\/client/i,
  // Facebook SDK integration
  /connect\.facebook\.net\/[a-z_]+\/sdk\.js/i,
  /fb-login-button/i,
  // Generic social/SSO container patterns
  /id\s*=\s*["'](?:social-login|sso-buttons|oauth-providers|social-auth)["']/i,
];

/**
 * Patterns in HTML that link to a registration page from a login page.
 */
const REGISTRATION_LINK_PATTERNS = [
  // Href pointing to registration paths
  /href\s*=\s*["'][^"']*\/(register|signup|sign-up|sign_up|create[_-]?account|join|enroll)[^"']*["']/i,
  // Anchor text suggesting registration
  /<a[^>]*>([^<]*?(create\s*an?\s*account|sign\s*up|register|join\s*now|get\s*started)[^<]*?)<\/a>/i,
];

export async function run({ request, response }, sdk) {
  if (!response) return;

  const host = request.getHost();
  const path = request.getPath();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only check HTML responses with successful status
  if (code < 200 || code >= 400) return;
  if (!respContentType.includes('text/html')) return;

  const bodyRaw = response.getBody()?.toText() ?? '';
  if (bodyRaw.length > 500000) return;
  if (bodyRaw.length < 100) return;

  const body = bodyRaw.toLowerCase();

  // Exclude password reset / account recovery pages — they share form fields
  // (password_confirm) with registration but are NOT self-signup
  const passwordResetIndicators = [
    'reset your password', 'reset password', 'new password', 'change password',
    'forgot password', 'password recovery', 'account recovery', 'set new password',
    'update password', 'change your password',
  ];
  const isPasswordResetPath = /\/(password|pwd|reset|recover|forgot)/i.test(path);
  const isPasswordResetBody = passwordResetIndicators.some((kw) => body.includes(kw));
  const isPasswordResetTitle = (bodyRaw.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] ?? '').toLowerCase();
  const isPasswordResetPage = isPasswordResetPath ||
    (isPasswordResetBody && passwordResetIndicators.some((kw) => isPasswordResetTitle.includes(kw)));
  if (isPasswordResetPage) return;

  const signals = [];
  let confidence = 'Low';

  // --- Signal 1: URL path matches registration pattern ---
  const isRegistrationPath = REGISTRATION_PATH_PATTERNS.some((re) => re.test(path));
  if (isRegistrationPath) {
    signals.push('URL path matches registration pattern');
    confidence = 'Medium';
  }

  // --- Signal 2: Page title or headings contain registration keywords ---
  const titleMatch = bodyRaw.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const titleText = titleMatch ? titleMatch[1].trim().toLowerCase() : '';
  const h1Match = bodyRaw.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i);
  const h1Text = h1Match ? h1Match[1].replace(/<[^>]+>/g, '').trim().toLowerCase() : '';

  const headingText = titleText + ' ' + h1Text;
  const headingHasRegistration = REGISTRATION_BODY_KEYWORDS.some((kw) =>
    headingText.includes(kw)
  );
  if (headingHasRegistration) {
    signals.push('Page title or heading contains registration keywords');
    confidence = 'High';
  }

  // --- Signal 3: Body contains registration keywords ---
  const bodyKeywordMatches = REGISTRATION_BODY_KEYWORDS.filter((kw) =>
    body.includes(kw)
  );
  if (bodyKeywordMatches.length >= 2) {
    signals.push(`Body contains ${bodyKeywordMatches.length} registration keywords: ${bodyKeywordMatches.slice(0, 3).join(', ')}`);
    if (confidence !== 'High') confidence = 'Medium';
  }

  // --- Signal 4: Registration form fields present ---
  const formFieldMatches = REGISTRATION_FORM_PATTERNS.filter((re) => re.test(bodyRaw));
  if (formFieldMatches.length > 0) {
    signals.push('Registration form fields detected (e.g. password confirmation, signup action)');
    confidence = 'High';
  }

  // --- Signal 5: OAuth / social login registration ---
  const oauthMatches = OAUTH_REGISTRATION_PATTERNS.filter((re) => re.test(bodyRaw));
  if (oauthMatches.length > 0) {
    signals.push(`OAuth/social login registration detected (${oauthMatches.length} provider indicator(s))`);
    if (confidence !== 'High') confidence = 'Medium';
    // Multiple OAuth providers is a strong signal of self-registration
    if (oauthMatches.length >= 2) confidence = 'High';
  }

  // --- Signal 6: Login page linking to registration ---
  const isLoginPath = LOGIN_PATH_PATTERNS.some((re) => re.test(path));
  const loginBodyKeywords = ['log in', 'login', 'sign in', 'signin', 'enter your password', 'enter your credentials'];
  const isLoginBody = loginBodyKeywords.some((kw) => body.includes(kw));
  const isLoginPage = isLoginPath || isLoginBody;

  if (isLoginPage) {
    const registrationLinks = REGISTRATION_LINK_PATTERNS.filter((re) => re.test(bodyRaw));
    if (registrationLinks.length > 0) {
      signals.push('Login page contains links/references to account registration');
      if (confidence === 'Low') confidence = 'Medium';

      // Extract the registration URL if possible
      const hrefMatch = bodyRaw.match(/href\s*=\s*["']([^"']*\/(register|signup|sign-up|sign_up|create[_-]?account|join|enroll)[^"']*)["']/i);
      if (hrefMatch) {
        signals.push(`Registration link found: ${hrefMatch[1]}`);
      }
    }
  }

  // --- Require at least one signal to fire ---
  if (signals.length === 0) return;

  // Promote to High if we have 3+ signals regardless
  if (signals.length >= 3) confidence = 'High';

  const isDirectRegistration = isRegistrationPath || formFieldMatches.length > 0 || headingHasRegistration;
  const hasOAuth = oauthMatches.length > 0;
  let title;
  if (isDirectRegistration && hasOAuth) {
    title = 'DETECT: Account Registration / Self Sign-Up Page (Includes OAuth)';
  } else if (isDirectRegistration) {
    title = 'DETECT: Account Registration / Self Sign-Up Page';
  } else if (hasOAuth) {
    title = 'DETECT: Account Registration via OAuth / Social Login';
  } else {
    title = 'DETECT: Account Registration Available (Linked from Login)';
  }

  const dedupeKey = `detect:hunt-account-registration-surface:${host}`;

  const details = [
    `Host: ${host}`,
    `Path: ${path}`,
    `Confidence: ${confidence}`,
    `Signals:`,
    ...signals.map((s) => `  - ${s}`),
    '',
    'Self-registration allows attackers to create accounts for further testing of authenticated attack surface, privilege escalation, IDOR, and business logic flaws.',
    'Next step: Dispatch account-provisioner agent to register test accounts, then explore authenticated functionality for access control issues, IDOR, privilege escalation, and business logic vulnerabilities',
    'Agent: agents/account-provisioner/',
    'Skill: ~/.claude/skills/account-provisioner/',
  ].join('\n');

  await sdk.findings.create({
    title,
    description: details,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
