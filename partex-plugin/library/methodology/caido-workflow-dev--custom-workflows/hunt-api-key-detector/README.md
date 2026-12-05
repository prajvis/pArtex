# API Key Detector

**ID:** `hunt-api-key-detector`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies API keys, tokens, and secrets leaked in HTTP responses: AWS access keys, GCP API keys, Stripe keys (live and test), GitHub tokens, npm tokens, Slack webhook URLs, Twilio keys, SendGrid keys, Mailgun keys, and private key headers. Placeholder values (containing EXAMPLE, xxxx, YOUR_, placeholder, dummy) are automatically excluded. Matched values are masked after 20 characters. See `skills/account-takeover/`.

## Detection criteria

- **AWS Access Key**: `(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}`
- **GCP API Key**: `AIza[0-9A-Za-z\-_]{35}`
- **Stripe Key**: `(sk_live_|sk_test_|pk_live_|pk_test_)[0-9a-zA-Z]{24,}`
- **GitHub Token**: `(ghp_|gho_|ghu_|ghs_|ghr_)[a-zA-Z0-9]{36}`
- **npm Token**: `npm_[A-Za-z0-9]{36}`
- **Slack Webhook**: `https://hooks.slack.com/services/T.../B.../...`
- **Twilio Key**: `(SK|AC)[a-f0-9]{32}`
- **SendGrid Key**: `SG.[base64]{22}.[base64]{43}`
- **Mailgun Key**: `key-[a-zA-Z0-9]{32}`
- **Private Key**: `-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`
- Placeholders containing EXAMPLE, xxxx, YOUR_, placeholder, dummy are skipped
- Binary content types (image/*, audio/*, video/*, font/*) skipped

## Signal output

- **Title:** `DETECT: AWS Access Key Exposed in Response` / `DETECT: GitHub Token Exposed in Response` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-api-key:<host>:<path>:<slug>` (per key type per host-path)

## False positive rate

**Low** -- API key patterns use provider-specific prefixes with strict length requirements. Placeholder filtering removes documentation examples. Private key headers are definitive.

## Next steps

For AWS keys: use `aws sts get-caller-identity` to validate. For Stripe: test with `curl https://api.stripe.com/v1/charges -u <key>:`. For GitHub tokens: check scopes via API. For private keys: attempt SSH or TLS authentication. Always check for privilege escalation paths from the compromised credential.

## Community workflow overlap

**secret-sniffer** -- Community workflow with basic secret detection. **leakz** -- Community workflow covering some data leaks. This workflow adds provider-specific prefix matching, placeholder filtering, and value masking.
