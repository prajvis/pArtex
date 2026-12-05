# reCAPTCHA v2 + v3

## Detection

### v2 visible

```html
<div class="g-recaptcha" data-sitekey="6Le-wvkSAAAAAPBMRTvw0Q4Muexq9bi0DJwx_mJ-"></div>
```

DOM probe: `document.querySelector(".g-recaptcha")?.dataset.sitekey`.

### v2 invisible

Same `g-recaptcha` class, attribute `data-size="invisible"`. Sitekey extraction identical. Invoked via JS — `grecaptcha.execute()`. Token still flows into hidden textarea `#g-recaptcha-response`.

### v3 (score-based)

```html
<script src="https://www.google.com/recaptcha/api.js?render=6Lc-XXX"></script>
```

Sitekey = `render=` query param. Action tag passed via `grecaptcha.execute(sitekey, {action: 'submit'})`. Both action + sitekey required for solver.

## Solver Invocation

`--user-agent` defaults to canonical Chrome 124 UA from `ccurl/profiles/base.curl:11` — DO NOT override unless target requires a different UA AND your submit leg uses the same override.

### v2

```bash
openhunt captcha solve recaptcha-v2 \
  --website-url "https://target.com/signup" \
  --website-key "6Le-wvkSAAAAAPBMRTvw0Q4Muexq9bi0DJwx_mJ-"
```

### v3

```bash
openhunt captcha solve recaptcha-v3 \
  --website-url "https://target.com/signup" \
  --website-key "6Lc-XXX" \
  --action "submit" \
  --min-score 0.7
```

`--min-score` defaults to `0.7`. Higher = harder for solver, may take longer. Target sets its own threshold server-side — `0.7` covers most apps.

## Token Injection

### DOM path (chrome-devtools)

```javascript
const ta = document.querySelector("textarea#g-recaptcha-response, textarea[name='g-recaptcha-response']");
ta.style.display = "block";
ta.value = TOKEN;
ta.dispatchEvent(new Event("input", {bubbles: true}));

// fire v2 callback if widget waits on JS callback rather than DOM value
try {
  const id = Object.keys(___grecaptcha_cfg.clients)[0];
  const node = ___grecaptcha_cfg.clients[id];
  const cb = node?.callback ||
             Object.values(node || {}).find(v => v?.callback)?.callback;
  if (typeof cb === "function") cb(TOKEN);
} catch (e) {}
```

The textarea is `display:none` by default — toggling it visible is harmless but lets you eyeball the value during debugging.

### API path (ccurl)

```bash
cat > "$CCURL_BODY_DIR/signup.json" <<JSON
{"email":"...","password":"...","g-recaptcha-response":"$TOKEN"}
JSON
ccurl api POST "https://target.com/api/signup" --body-file "$CCURL_BODY_DIR/signup.json"
```

Form-encoded variants use `g-recaptcha-response=<TOKEN>`. Capture the failed submit via `chrome-devtools list_network_requests` to confirm encoding + field name.

## Edge Cases

- **UA mismatch silently fails.** Observed in practice: solving without pinning UA returned a valid token that the target rejected as bot traffic (server message along the lines of `"Please verify that you aren't a bot"`). Re-solving with `--user-agent` matching the chrome-devtools session's UA fixed it. Default is canonical Chrome 124 — leave alone unless overriding everywhere.
- **Multiple widgets on one page**: `___grecaptcha_cfg.clients` is keyed by widget id. Solve each widget separately, inject by widget id.
- **Enterprise reCAPTCHA**: different task type (`ReCaptchaV2EnterpriseTaskProxyLess`). Not in Phase 1. Detection: sitekey starts with `6Le` AND `<script src=".../enterprise.js?...">` present.
- **iframe-embedded captcha** (target embeds an `iframe` whose `src` hosts the form): solve for the iframe's URL + sitekey, not the parent. Use chrome-devtools `evaluate_script` against the iframe context.
- **CSRF token expires fast.** If the captcha solve takes >30s, the CSRF token harvested before the solve may be stale by the time of submit. Re-GET the form page just before submit to refresh CSRF (keep the captcha token — it has its own ~120s window). Observed in practice — first submit returned `CSRF token invalid`; second submit (fresh CSRF, same captcha token) succeeded with a `3xx` redirect to the confirmation route.
