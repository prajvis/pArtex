# Business Logic Surface

**ID:** `hunt-business-logic-surface`
**Category:** Access Control
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies business logic attack surface by scanning for client-controlled pricing fields, payment status indicators, boolean eligibility gates, subscription tier flags, one-time action endpoints, multi-step workflow parameters, payment/checkout paths, role/permission assignment fields, and SPA state management exposure in request/response pairs.

## Detection criteria

- Client-supplied price/amount fields (`price`, `amount`, `total`, `cost`, `subtotal`, `unit_price`, `shipping`, `discount_amount`, `tax`, `fee`, `charge`, `rate`) in POST/PUT/PATCH request bodies
- Payment status keywords (`resultCode`, `paymentStatus`, `payment_status`, `transaction_status`, `order_status`, `Authorised`, `Refused`, `payment_result`, `txn_status`) in JSON responses
- Boolean eligibility/verification flags (`isEligible`, `verified`, `isVerified`, `approved`, `isApproved`, `allowed`, `isAllowed`) set to true/false in JSON responses
- Subscription/tier/premium flags (`is_premium`, `isPremium`, `subscription`, `tier`, `is_paid`, `feature_flags`, `entitlements`, `subscription_tier`) in JSON responses
- One-time action endpoint paths (`/coupon`, `/discount`, `/promo`, `/referral`, `/redeem`, `/voucher`, `/reward`, `/bonus`, `/invite`, `/claim`, `/activate`, `/gift`, `/trial`) on POST/PUT/PATCH
- Multi-step workflow parameters (`step`, `stage`, `phase`, `wizard`, `current_step`, `checkout_step`, `workflow_step`) in request bodies
- Payment/checkout endpoint paths (`/checkout`, `/payment`, `/billing`, `/purchase`, `/order`, `/cart`, `/subscribe`, `/pay`) returning 2xx
- Role/permission assignment fields (`role`, `permission`, `user_role`, `access_level`, `privilege`, `is_admin`, `admin`, `group`, `role_id`) in POST/PUT/PATCH request bodies
- SPA state management patterns (`__NEXT_DATA__`, `__NUXT__`, `window.__STATE__`, `window.__INITIAL_STATE__`, `window.__REDUX_STATE__`, `window.__PRELOADED_STATE__`) in response bodies

## Signal output

- **Title:** `DETECT: Client-Supplied Price/Amount Fields (POST)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-business-logic:<host>:<method>:<path>:<slug>`

## False positive rate

Medium

## Next steps

- Map the full business logic flow and test for price manipulation by setting values to 0, negative, or 0.01
- Test one-time action endpoints for replay attacks by repeating requests multiple times
- Attempt step skipping by jumping directly to the final step in multi-step workflows
- Modify boolean eligibility flags in responses or skip eligibility check endpoints entirely
- Test role/permission fields for privilege escalation via mass assignment
- Inspect SPA state dumps for sensitive data leakage (user roles, feature flags, API keys)
