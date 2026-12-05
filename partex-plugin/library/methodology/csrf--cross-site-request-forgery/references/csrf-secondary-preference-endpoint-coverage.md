# Classic CSRF via Missing Token on Secondary Preference Forms

Platforms protect high-value forms (login, payment, password change) with CSRF tokens but miss **secondary preference and settings forms** — older or less-maintained sections. Inconsistent protection → enumerate ALL forms, not just primary flows.

---

## Indicators

- State-changing POST in preference/settings/profile lacks hidden CSRF token field
- No `_token`, `csrf`, `authenticity_token`, `nonce`, or equivalent in form or headers
- Removing token (if present) and replaying → same successful response
- Endpoint in secondary/low-traffic section (notification settings, seller preferences, display options, contact info)

---

## Exploitation Methodology

1. Spider/crawl full app to enumerate all state-changing forms
2. For each POST form: inspect for CSRF token in HTML source and captured requests
3. Focus on secondary features: preference pages, settings toggles, profile fields, notification controls
4. Test server-side validation: remove token, replay — if action succeeds, not validated server-side
5. Check GET-based state changes (`<img src="...">` as zero-interaction vector)

---

## Examples

### Endpoint 1: Custom seller/preference message

```
POST https://target.example.com/account/preferences/seller-message-submit
```

```html
<form id="csrf_form" action="https://target.example.com/account/preferences/seller-message-submit" method="post">
  <input type="hidden" name="seller_customized_message" value="CSRF payload">
  <input type="hidden" name="chars_left" value="1995">
  <input type="hidden" name="form_charset" value="UTF-8">
  <input type="hidden" name="submit.x" value="Submit">
</form>
<script>document.getElementById('csrf_form').submit();</script>
```

### Endpoint 2: Payment receiving preferences

```
POST https://target.example.com/account/preferences/payment-receiving
```

Parameters: `pref_closed_balance`, `pref_duplicate_invoice_id`, `pref_apu`, `pref_block_youth_payments`, `cc_statement_name`, `cc_statement_longname`

---

## Checklist

- [ ] Enumerate all forms via Spider/Crawl
- [ ] For each POST: check for token in both form and request headers
- [ ] Test settings/preferences — often less hardened
- [ ] Test secondary features (notification settings, display prefs, contact info)
- [ ] Verify server-side token validation: remove token and replay
- [ ] Check GET-based state changes: `<img src="https://target.example.com/action?param=value">`

## Key Takeaways

- Secondary preference/settings endpoints frequently missed in CSRF token rollouts
- Enumerate ALL forms; token in HTML doesn't guarantee server-side enforcement
- GET-based state changes via `<img src>` = zero-interaction vector
