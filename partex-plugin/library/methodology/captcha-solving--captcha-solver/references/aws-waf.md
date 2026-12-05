# AWS WAF CAPTCHA + Challenge

AWS WAF has two CAPTCHA modes — JS challenge (token-based, no user interaction) and image CAPTCHA (recognition mode). Phase 1 covers the token mode.

## Detection

Response or page contains:

```html
<script src="https://<id>.token.awswaf.com/<region>/<key>/challenge.js"></script>
```

Or response header: `x-amzn-waf-action: challenge`. Set-Cookie sets `aws-waf-token=<short>` on the challenge response — the cookie value is what the real session needs.

DOM probe:

```javascript
const tag = document.querySelector("script[src*='token.awswaf.com']");
const url = tag?.src;                          // full challenge.js URL
const m   = url?.match(/awswaf\.com\/([^/]+)\/([^/]+)\/challenge\.js/);
const region = m?.[1];
const key    = m?.[2];
```

## Solver Invocation

`--user-agent` defaults to canonical Chrome 124 UA from `ccurl/profiles/base.curl:11`. WAF cookie binds to the UA used during solve — submit leg MUST send the same UA.

```bash
openhunt captcha solve aws-waf \
  --website-url "https://target.com/signup" \
  --website-key "$KEY" \
  --aws-key-id "$KEY_ID"            # from challenge.js URL
```

The `--aws-key-id` flag maps to capsolver's `awsKey` field. Without it the wrapper aborts before calling capsolver — exit 2 with `--aws-key-id required for aws-waf`.

## Cookie Injection

```bash
TOKEN=$(echo "$TOKEN_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

ccurl api POST "https://target.com/api/signup" \
  --cookie "aws-waf-token=$TOKEN" \
  --body-file "$CCURL_BODY_DIR/signup.json"
```

Cookie is path-scoped to `/`, domain matches the target host. Must accompany EVERY request to the protected path — WAF re-challenges on first miss.

## Phase 2: Image Recognition Mode

Not in Phase 1. Detection: WAF returns a 4-tile grid + base64 image. Solver task type `AwsWafClassification` — image bytes go to capsolver, solver returns selected tile indices. A future `aws-waf-recognition` type slug is reserved for this (positional, like the Phase 1 types); not yet implemented.

## Edge Cases

- **Cookie expires fast** — typically 5 min, sometimes shorter. Re-solve aggressively for long-running flows.
- **IP-bound** — like Cloudflare, the cookie is fingerprinted to the IP that solved. If the runtime egresses from a different IP than the solver, the WAF re-challenges. Note `--proxy` is only wired into the `cloudflare-challenge` task; the aws-waf task type is proxyless, so re-solve from the runtime's own egress rather than proxying the solver.
- **Multi-region WAF** — `challenge.js` URLs embed a region segment, but the wrapper has **no `--region` flag**; capsolver infers the region from `--website-url` + `--aws-key-id` (the `<key>` from that same `challenge.js` URL). Pass `--aws-context` / `--aws-challenge-js` when the challenge needs the full context.
