/**
 * OpenHunt Detection: Business Logic Surface
 * ID: hunt-business-logic-surface
 * Category: Access Control
 * Colour: #f59e0b
 * Dedup: per-host-method-path
 * Skill refs: ~/.claude/skills/business-logic-errors/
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

  // --- Detection 1: Client-supplied price/amount fields in POST/PUT/PATCH ---
  if (['POST', 'PUT', 'PATCH'].includes(method) && reqBody.length > 0) {
    const priceFields = [
      'price', 'amount', 'total', 'cost', 'subtotal', 'unit_price',
      'unitPrice', 'shipping', 'discount_amount', 'discountAmount',
      'tax', 'fee', 'charge', 'rate'
    ];
    const foundPriceFields = [];
    for (const field of priceFields) {
      const regex = new RegExp(`"${field}"\\s*:\\s*[\\d"\\.]`, 'i');
      if (regex.test(reqBody)) {
        foundPriceFields.push(field);
      }
    }
    if (foundPriceFields.length > 0) {
      findings.push({
        title: `DETECT: Client-Supplied Price/Amount Fields (${method})`,
        detail: `Fields in request body: ${foundPriceFields.join(', ')}\nMethod: ${method}\nClient-controlled monetary values may allow price manipulation — test by setting price to 0, negative, or 0.01`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 2: Payment status keywords in JSON responses ---
  if (contentType.includes('json') && respBody.length > 0) {
    const paymentStatusKeys = [
      'resultCode', 'paymentStatus', 'payment_status', 'transaction_status',
      'order_status', 'Authorised', 'Refused', 'payment_result', 'txn_status'
    ];
    const foundPaymentKeys = [];
    for (const key of paymentStatusKeys) {
      if (respBody.includes(`"${key}"`)) {
        foundPaymentKeys.push(key);
      }
    }
    if (foundPaymentKeys.length > 0) {
      findings.push({
        title: 'DETECT: Payment Status Fields in Response',
        detail: `Payment status fields: ${foundPaymentKeys.join(', ')}\nExposed payment status indicators may allow client-side payment verification bypass — test by intercepting and modifying status values`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 3: Boolean eligibility/verification flags in JSON responses ---
  if (contentType.includes('json') && respBody.length > 0) {
    const boolFlags = [
      'isEligible', 'is_eligible', 'verified', 'isVerified',
      'approved', 'isApproved', 'allowed', 'isAllowed',
      'eligible', 'is_verified', 'is_approved', 'is_allowed'
    ];
    const foundFlags = [];
    for (const flag of boolFlags) {
      const regex = new RegExp(`"${flag}"\\s*:\\s*(true|false|"true"|"false")`, 'i');
      if (regex.test(respBody)) {
        foundFlags.push(flag);
      }
    }
    if (foundFlags.length > 0) {
      findings.push({
        title: 'DETECT: Boolean Eligibility/Verification Flags',
        detail: `Flags in response: ${foundFlags.join(', ')}\nClient-visible boolean gates may be enforced only client-side — test by modifying response values or skipping the eligibility check endpoint entirely`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 4: Subscription/plan/tier/premium flags in JSON responses ---
  if (contentType.includes('json') && respBody.length > 0) {
    const subFlags = [
      'is_premium', 'isPremium', 'subscription', 'plan', 'tier',
      'is_paid', 'isPaid', 'feature_flags', 'featureFlags',
      'entitlements', 'subscription_tier', 'subscriptionTier',
      'account_type', 'accountType', 'plan_id', 'planId'
    ];
    const foundSubFlags = [];
    for (const flag of subFlags) {
      if (respBody.includes(`"${flag}"`)) {
        foundSubFlags.push(flag);
      }
    }
    if (foundSubFlags.length >= 1) {
      // Only flag if we see tier/premium type fields (not just generic "plan" in any context)
      const highValueFlags = foundSubFlags.filter(f =>
        /premium|tier|entitlement|feature_flag|is_paid|subscription/i.test(f)
      );
      if (highValueFlags.length > 0) {
        findings.push({
          title: 'DETECT: Subscription/Tier Flags in Response',
          detail: `Flags in response: ${foundSubFlags.join(', ')}\nSubscription tier data exposed in response — test if modifying these values or sending requests as a free-tier user grants premium features`,
          confidence: 'Medium',
        });
      }
    }
  }

  // --- Detection 5: One-time action endpoint paths ---
  const oneTimePatterns = [
    '/coupon', '/discount', '/promo', '/referral', '/redeem',
    '/voucher', '/reward', '/bonus', '/invite', '/claim', '/activate',
    '/gift', '/trial', '/signup-bonus'
  ];
  const matchedOneTime = oneTimePatterns.filter(p => pathLower.includes(p));
  if (matchedOneTime.length > 0 && ['POST', 'PUT', 'PATCH'].includes(method)) {
    findings.push({
      title: `DETECT: One-Time Action Endpoint (${method})`,
      detail: `Path: ${path}\nMatched patterns: ${matchedOneTime.join(', ')}\nOne-time actions (coupons, referrals, rewards) are prime targets for replay attacks — test by repeating the request multiple times`,
      confidence: 'High',
    });
  }

  // --- Detection 6: Multi-step workflow parameters in request ---
  if (reqBody.length > 0) {
    const stepParams = [
      'step', 'stage', 'phase', 'wizard', 'current_step',
      'currentStep', 'flow_state', 'flowState', 'checkout_step',
      'checkoutStep', 'workflow_step', 'workflowStep'
    ];
    const foundStepParams = [];
    for (const param of stepParams) {
      const regex = new RegExp(`"${param}"\\s*:`, 'i');
      if (regex.test(reqBody)) {
        foundStepParams.push(param);
      }
    }
    if (foundStepParams.length > 0) {
      findings.push({
        title: 'DETECT: Multi-Step Workflow Parameters',
        detail: `Step parameters in request: ${foundStepParams.join(', ')}\nClient-controlled workflow step indicators may allow step skipping — test by jumping directly to the final step or submitting out-of-order`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 7: Payment/checkout endpoint paths ---
  const paymentPatterns = [
    '/checkout', '/payment', '/billing', '/purchase',
    '/order', '/cart', '/subscribe', '/pay'
  ];
  const matchedPayment = paymentPatterns.filter(p => pathLower.includes(p));
  if (matchedPayment.length > 0 && code >= 200 && code < 300) {
    findings.push({
      title: 'DETECT: Payment/Checkout Endpoint',
      detail: `Path: ${path}\nMethod: ${method}\nMatched patterns: ${matchedPayment.join(', ')}\nPayment endpoints are high-value targets — test for price manipulation, currency confusion, race conditions on payment confirmation, and step-skipping`,
      confidence: 'Medium',
    });
  }

  // --- Detection 8: Role/permission assignment fields in request body ---
  if (['POST', 'PUT', 'PATCH'].includes(method) && reqBody.length > 0) {
    const roleFields = [
      'role', 'permission', 'permissions', 'user_role', 'userRole',
      'access_level', 'accessLevel', 'privilege', 'is_admin', 'isAdmin',
      'admin', 'group', 'groups', 'role_id', 'roleId'
    ];
    const foundRoleFields = [];
    for (const field of roleFields) {
      const regex = new RegExp(`"${field}"\\s*:`, 'i');
      if (regex.test(reqBody)) {
        foundRoleFields.push(field);
      }
    }
    if (foundRoleFields.length > 0) {
      findings.push({
        title: `DETECT: Role/Permission Fields in Request (${method})`,
        detail: `Fields in request body: ${foundRoleFields.join(', ')}\nClient-supplied role/permission fields may allow privilege escalation via mass assignment — test by adding is_admin:true or elevating role values`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 9: SPA state management exposure in response ---
  if (respBody.length > 0) {
    const spaPatterns = [
      { pattern: '__NEXT_DATA__', name: 'Next.js __NEXT_DATA__' },
      { pattern: '__NUXT__', name: 'Nuxt __NUXT__' },
      { pattern: 'window.__STATE__', name: 'window.__STATE__' },
      { pattern: 'window.__INITIAL_STATE__', name: 'window.__INITIAL_STATE__' },
      { pattern: 'window.__REDUX_STATE__', name: 'Redux state' },
      { pattern: 'window.__PRELOADED_STATE__', name: 'Preloaded state' },
    ];
    const foundSpa = [];
    for (const sp of spaPatterns) {
      if (respBody.includes(sp.pattern)) {
        foundSpa.push(sp.name);
      }
    }
    if (foundSpa.length > 0) {
      findings.push({
        title: 'DETECT: SPA State Management Exposure',
        detail: `State patterns found: ${foundSpa.join(', ')}\nSPA state dumps may contain sensitive data including user roles, feature flags, API keys, and internal IDs that are not intended for the current user context`,
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-business-logic:${host}:${method}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Map the full business logic flow and test for price manipulation, step skipping, replay attacks, and privilege escalation\nSkill: ~/.claude/skills/business-logic-errors/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
