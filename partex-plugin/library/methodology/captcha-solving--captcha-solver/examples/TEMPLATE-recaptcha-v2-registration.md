# Template — Unblock `account-provisioner` Step 2 on a reCAPTCHA v2 Page

Concrete walkthrough for the common case: target signup form gated by reCAPTCHA v2, calling skill is `account-provisioner`. Both transport paths shown side-by-side. Values below are placeholders — swap in the real target URL, form field names, and success signals for the program you are authorised to test.

## Pre-conditions

- `CAPSOLVER_API_KEY` env set OR `~/.claude/config/secrets.json` has `capsolver.apiKey`
- Chrome-devtools daemon proxying through Caido (`account-provisioner/SKILL.md:649-657`)
- Synthetic identity already generated per `account-provisioner` Step 1

## Variables

```bash
TARGET_URL="https://signup.example.com/signup"     # signup page
SUBMIT_URL="https://signup.example.com/signup"     # form action (often POSTs to the same URL — 303 → a confirmation route on success)
EMAIL="<synthetic email — account-provisioner Step 1>"
PASSWORD="<24-char from account-provisioner Step 1>"
NAME="<synthetic display name — account-provisioner Step 1>"
# Canonical UA — same value across solver call AND every submit leg (curl OR chrome-devtools).
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
```

## Step A — Detect captcha + extract sitekey

```bash
chrome-devtools navigate "$TARGET_URL"

PROBE=$(chrome-devtools evaluate_script "
  const el = document.querySelector('.g-recaptcha, [data-sitekey]');
  return JSON.stringify({
    sitekey: el?.dataset.sitekey || null,
    invisible: el?.dataset.size === 'invisible',
    url: location.href
  });
")

SITEKEY=$(echo "$PROBE" | python3 -c 'import sys,json; print(json.load(sys.stdin)["sitekey"])')
```

Empty `SITEKEY` → page does not use reCAPTCHA v2; re-run pre-flight against Turnstile / AWS WAF probes.

## Step B — Solve (UA-pinned)

```bash
TOKEN_JSON=$(openhunt captcha solve recaptcha-v2 \
  --website-url "$TARGET_URL" \
  --website-key "$SITEKEY" \
  --user-agent "$UA" \
  --timeout 120)

# Inspect status first — wrapper may have exited non-zero
STATUS=$(echo "$TOKEN_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["status"])')
if [ "$STATUS" != "ok" ]; then
  # fire account-provisioner Step 7c MANUAL INTERVENTION webhook
  exit 1
fi

TOKEN=$(echo "$TOKEN_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
# Sanity: solver's UA must equal $UA for every submit leg
SOLVER_UA=$(echo "$TOKEN_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["user_agent"])')
[ "$SOLVER_UA" = "$UA" ] || { echo "UA MISMATCH — would be rejected by target"; exit 1; }
```

## Step C1 — curl path (form-encoded)

Two-step pattern for the common case where the target issues a per-form CSRF token bound to the session cookie:

```bash
JAR=/tmp/cap-signup-jar.txt
HTML=/tmp/cap-signup.html
rm -f "$JAR"

# 1. GET signup page → harvest fresh CSRF token + cookies
curl -s -A "$UA" -c "$JAR" "$TARGET_URL" -o "$HTML"
CSRF=$(python3 -c '
import re
html = open("'"$HTML"'").read()
m = re.search(r"name=[\"\047]csrf_token[\"\047]\s+value=[\"\047]([^\"\047]+)[\"\047]", html)
print(m.group(1) if m else "")
')

# 2. POST form — UA matches solver UA, fresh CSRF, captcha token in body.
#    Adapt the field names below to the target form (inspect the GET'd HTML).
RESP=/tmp/cap-post.html
HDR=/tmp/cap-post.hdr
curl -s -A "$UA" -b "$JAR" -c "$JAR" \
  -e "$TARGET_URL" \
  -D "$HDR" \
  -X POST "$SUBMIT_URL" \
  --data-urlencode "name=$NAME" \
  --data-urlencode "country=US" \
  --data-urlencode "email=$EMAIL" \
  --data-urlencode "password=$PASSWORD" \
  --data-urlencode "password_confirm=$PASSWORD" \
  --data-urlencode "tos=on" \
  --data-urlencode "g_recaptcha_response=$TOKEN" \
  --data-urlencode "csrf_token=$CSRF" \
  -o "$RESP"

grep -i '^location:' "$HDR"
```

Success indicators: a `3xx` redirect (commonly `HTTP/2 303`) whose `location:` points at the target's email-confirmation route; the verification email is then readable via `openhunt mail list` (match the `To:` plus-alias assigned in Step 1), then `openhunt mail read <id>`.

If the response says `CSRF token invalid`, the CSRF expired between GET and POST (solve took too long). Re-GET to refresh CSRF; the captcha token is still good for ~2 minutes.

## Step C2 — chrome-devtools path

Chrome must be launched with `--user-agent="$UA"` so its UA matches the solver's. Stage the token via a small set-script first, then a single fill+submit script (keeps the per-call source size manageable for 2k-char tokens). Adapt the selectors to the target form:

```javascript
// Set 1: stage token into window.__capToken
() => { window.__capToken = "<TOKEN literal — paste full string here>"; return {set: window.__capToken.length}; }

// Set 2: fill + inject + fire callback + submit
async () => {
  // wait for ___grecaptcha_cfg to load
  const start = Date.now();
  while (Date.now() - start < 8000) {
    if (window.___grecaptcha_cfg && Object.keys(window.___grecaptcha_cfg.clients || {}).length) break;
    await new Promise(r => setTimeout(r, 200));
  }
  const setVal = (sel, value) => {
    const el = document.querySelector(sel);
    if (!el) return null;
    const proto = el.tagName === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", {bubbles: true}));
    el.dispatchEvent(new Event("change", {bubbles: true}));
    return el.value;
  };
  setVal("input[name='name']", "<name>");
  setVal("select[name='country']", "US");                               // ISO-2, not display name
  setVal("input[name='email']", "<email>");
  setVal("input[name='password']", "<password>");
  setVal("input[name='password_confirm']", "<password>");
  setVal("input[name='g_recaptcha_response']", window.__capToken);
  document.querySelector("input[name='tos']").checked = true;
  // fire reCAPTCHA v2 callback so the gated submit button unlocks
  for (const id of Object.keys(window.___grecaptcha_cfg?.clients || {})) {
    const stack = [window.___grecaptcha_cfg.clients[id]];
    while (stack.length) {
      const cur = stack.pop();
      if (!cur || typeof cur !== "object") continue;
      for (const k of Object.keys(cur)) {
        if (typeof cur[k] === "function" && k === "callback") {
          try { cur[k](window.__capToken); } catch (e) {}
        } else if (cur[k] && typeof cur[k] === "object") stack.push(cur[k]);
      }
    }
  }
  document.querySelector("form").submit();   // form.submit() bypasses the dom-button click reliability issue
  return {submitted: true};
}
```

Then `chrome-devtools wait_for "<confirmation-page heading or route>"`.

Success indicators: page transitions to the target's email-confirmation route; `chrome-devtools list_network_requests` shows the signup POST returning a `3xx`.

## Step D — Continue `account-provisioner`

Hand control back to `account-provisioner` Step 3 (email verification via `openhunt mail`). Skill resumes its normal flow.

## Failure handoff

Solver exit != 0 OR target rejects token after 3 retries → fire `account-provisioner` Step 7c MANUAL INTERVENTION webhook with `BLOCKER` set to a backtick-wrapped reason such as:

```
Captcha solver returned no token after 3 attempts for `$TARGET_URL`: <reason from JSON>
```

If target rejects WITH a valid solver token (server msg like `"Please verify that you aren't a bot"`), check UA pinning first — most common cause. Re-solve and re-submit with the same `$UA` on both legs before escalating.
