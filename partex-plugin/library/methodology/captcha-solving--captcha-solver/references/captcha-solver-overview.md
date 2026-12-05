# Captcha Solver — Overview

End-to-end model: `openhunt captcha solve` is a thin shell wrapper around `cli/lib/captcha.py`, which calls `python3-capsolver` library, which talks to `https://api.capsolver.com` via the two-step `createTask` + `getTaskResult` polling pattern.

## Endpoints

| Endpoint | Purpose |
|---|---|
| `POST /createTask` | Submit task with `{clientKey, task: {type, websiteURL, websiteKey, ...}}`, returns `{taskId}` |
| `POST /getTaskResult` | Poll with `{clientKey, taskId}`, returns `{status: "ready"\|"processing", solution: {...}}` |
| `POST /getBalance` | Returns `{balance: float}` |
| `POST /feedbackTask` | Report a token that the target rejected — capsolver may refund |

Server-A: `https://api.capsolver.com`. Server-B fallback: `https://api-stable.capsolver.com`. Library auto-fails-over.

## Task-Type Matrix

| Wrapper `<type>` | Library class | Capsolver task `type` | Solution field | Inject as |
|---|---|---|---|---|
| `recaptcha-v2` | `ReCaptcha` | `ReCaptchaV2TaskProxyLess` | `gRecaptchaResponse` | `g-recaptcha-response` form/textarea |
| `recaptcha-v3` | `ReCaptcha` | `ReCaptchaV3TaskProxyLess` | `gRecaptchaResponse` | `g-recaptcha-response` form/textarea |
| `turnstile` | `Cloudflare` | `AntiTurnstileTaskProxyLess` | `token` | `cf-turnstile-response` form field |
| `cloudflare-challenge` | `Cloudflare` | `AntiCloudflareTask` | `token`, `userAgent` | `cf_clearance` cookie + `User-Agent` header pinned to returned UA |
| `aws-waf` | `AwsWaf` | `AntiAwsWafTaskProxyLess` | `cookie` | `aws-waf-token` cookie |

Phase 2 — added once Phase 1 ships:

| Wrapper `<type>` | Library class | Capsolver task `type` |
|---|---|---|
| `aws-waf-recognition` | `AwsWaf` | `AwsWafClassification` |
| `datadome` | `DatadomeSlider` | `DatadomeSliderTask` |
| `geetest` | `GeeTest` | `GeetestTaskProxyLess` |

## Polling Pattern

Library handles polling internally — caller invokes `ReCaptcha(api_key=...).captcha_handler(...)`, library blocks until `status == "ready"` or timeout. Default poll interval ~3s, default timeout configurable via wrapper `--timeout`.

## Common Error Codes

| Code | Meaning | Wrapper exit |
|---|---|---|
| `ERROR_KEY_DOES_NOT_EXIST` | Bad API key | 3 |
| `ERROR_ZERO_BALANCE` | Out of credit | 3 |
| `ERROR_TASK_NOT_SUPPORTED` | Sitekey/url not supported for this task type | 3 |
| `ERROR_RECAPTCHA_INVALID_SITEKEY` | Wrong sitekey | 3 |
| `ERROR_CAPTCHA_UNSOLVABLE` | Workers gave up | 1 (retry once) |
| `ERROR_PROXY_*` | Proxy config issue (when `--proxy` used) | 1 |
| HTTP 5xx from capsolver | Transient | 1 |

## Cost Model

Per-solve pricing varies by task type. Cost surfaced in `getTaskResult` response under `cost` field (string USD). Wrapper logs to JSONL after every solve regardless of status.

## References

- API docs: https://docs.capsolver.com/en/guide/api-server/
- Library docs: https://andreidrang.github.io/python3-capsolver/
