# Cloudflare Turnstile

Turnstile is Cloudflare's drop-in reCAPTCHA replacement. Lives as a widget on a normal page — distinct from the Cloudflare **Challenge** interstitial (separate reference).

## Detection

```html
<div class="cf-turnstile" data-sitekey="0x4AAAAAAA..." data-callback="onTurnstileSuccess"></div>
```

DOM probe:

```javascript
const el = document.querySelector(".cf-turnstile, [data-cf-sitekey]");
const sitekey = el?.dataset.sitekey || el?.dataset.cfSitekey;
const action  = el?.dataset.action || null;       // optional
const cdata   = el?.dataset.cdata  || null;       // optional, target-bound nonce
```

Iframe variant: `iframe[src*="challenges.cloudflare.com/turnstile"]`. Sitekey in the iframe URL path.

## Solver Invocation

`--user-agent` defaults to canonical Chrome 124 UA from `ccurl/profiles/base.curl:11`. Submit leg MUST use the same UA — UA mismatch invalidates the token server-side.

```bash
openhunt captcha solve turnstile \
  --website-url "https://target.com/signup" \
  --website-key "0x4AAAAAAA..." \
  [--page-action "$ACTION"] \
  [--page-data "$CDATA"]
```

`--page-action` + `--page-data` only required if the widget renders with `data-action` / `data-cdata`. Both bind the token to a specific user session — omit them and the target will reject the token with `invalid-token`.

## Token Injection

### DOM path

```javascript
document.querySelector("input[name='cf-turnstile-response']").value = TOKEN;
// fire callback if the widget gates on JS, not DOM
try {
  if (typeof turnstile !== "undefined") {
    const widgetId = turnstile.render?.widgets ? Object.keys(turnstile.render.widgets)[0] : null;
    if (widgetId) turnstile.execute(widgetId);
  }
} catch (e) {}
```

### API path

```bash
cat > "$CCURL_BODY_DIR/signup.json" <<JSON
{"email":"...","password":"...","cf-turnstile-response":"$TOKEN"}
JSON
ccurl api POST "https://target.com/api/signup" --body-file "$CCURL_BODY_DIR/signup.json"
```

## Edge Cases

- **`data-cdata` (customer-data)** is a target-side nonce — capture it fresh per session. Stale `cdata` → server rejects token.
- **Multiple Turnstile widgets** on one page: distinguish by widget id from `turnstile.render.widgets`. Solve each independently.
- **`always_invisible`** mode: no widget visible, page calls `turnstile.execute()` on submit. Token flows the same way — inject after solve, then click submit.
