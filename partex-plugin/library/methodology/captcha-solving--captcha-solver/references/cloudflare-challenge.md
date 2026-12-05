# Cloudflare Challenge (Interstitial)

Distinct from Turnstile widget. Whole-page 5xx interstitial that gates access to the real site until the visitor proves browser-like JS execution. Solver returns a `cf_clearance` cookie + matching `User-Agent` — pin both for the duration of the session.

## Detection

HTTP response signatures:

- `HTTP/1.1 403 Forbidden` or `503 Service Unavailable`
- Response header: `cf-mitigated: challenge`
- Response body contains `<script src="/cdn-cgi/challenge-platform/...">` and `__cf_chl_opt = {...}`
- No useful response body — the real app is hidden behind the challenge

Chrome-devtools `list_network_requests` shows the parent navigation returning the challenge HTML instead of the target page.

## Solver Invocation

No sitekey — solver renders the challenge page itself.

```bash
openhunt captcha solve cloudflare-challenge \
  --website-url "https://target.com/signup" \
  [--proxy "socks5://user:pass@host:port"]
```

`--proxy` recommended when the target's challenge is geo-gated or IP-rate-limited. Capsolver workers will be on different IPs than your runtime — without a proxy, returned cookie may bind to capsolver's IP, not yours, and the target will re-challenge on the next request.

UA pinning: cloudflare-challenge is the ONE captcha type where the solver picks its own UA (CF binds the `cf_clearance` cookie to a specific browser fingerprint). The wrapper surfaces this UA in the JSON output (`user_agent` field) — caller MUST use it for every subsequent request to that host, overriding the canonical Chrome 124 UA for the duration of the session. All other captcha types: canonical Chrome 124 UA, no override.

## Solution Shape

Solver returns:

```json
{
  "status": "ok",
  "token": "<cf_clearance value>",
  "user_agent": "Mozilla/5.0 ... (specific UA the solver used)",
  "task_id": "...",
  "cost_usd": 0.002,
  "task_type": "AntiCloudflareTask"
}
```

Wrapper exposes `user_agent` in the JSON output for `cloudflare-challenge` type only.

## Cookie + UA Injection

ccurl path:

```bash
CF_CLEARANCE=$(echo "$TOKEN_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
CF_UA=$(echo "$TOKEN_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["user_agent"])')

ccurl api GET "https://target.com/" \
  --cookie "cf_clearance=$CF_CLEARANCE" \
  --user-agent "$CF_UA"
```

Every subsequent request to that host MUST reuse both. Drop either → Cloudflare re-challenges.

chrome-devtools path:

```javascript
// set cookie via CDP
await new Promise(r => chrome.cookies.set({
  url: "https://target.com/",
  name: "cf_clearance",
  value: TOKEN,
  domain: "target.com",
  path: "/",
  secure: true,
  httpOnly: true,
}, r));
```

Then close + reopen the page with the override UA via `chrome-devtools emulate { userAgent: TOKEN_JSON.user_agent }` (browser must be re-launched with the override for it to stick on subsequent navigations).

## Edge Cases

- **IP rotation invalidates the cookie.** If the runtime IP changes mid-session, re-solve.
- **`cf_chl_opt` re-issued on every page load.** Don't re-use a `cf_clearance` cookie across hosts — it's host-scoped.
- **Combined with Turnstile:** some sites use Challenge for the landing page AND Turnstile on the signup form. Solve Challenge first → set cookie → fetch signup page → solve Turnstile widget → submit.
