# Webhook Integration Surface

**ID:** `hunt-webhook-integration`
**Category:** Miscellaneous High-Value
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Identifies webhook and callback integration points in two ways: (A) webhook-related parameters in POST/PUT/PATCH requests that accept URLs the server will contact, and (B) third-party service webhook/API URLs leaked in response bodies. Webhook parameters are high-value SSRF targets because the application is designed to make outbound requests to user-supplied URLs. Exposed service URLs may reveal API keys, webhook secrets, or internal integration architecture. See `skills/server-side-request-forgery/`.

## Detection criteria

### Path A: Webhook parameters (POST/PUT/PATCH only)
- Scans query string and request body (form-urlencoded and JSON) for parameter names: `webhook`, `webhook_url`, `webhookUrl`, `callback`, `callback_url`, `callbackUrl`, `notify_url`, `notifyUrl`, `ping_url`, `event_url`, `post_url`, `status_callback`, `ipn_url`, `return_url`

### Path B: Third-party service URLs in responses
- Slack: `hooks.slack.com/services/`
- Discord: `discord.com/api/webhooks/`
- Stripe: `api.stripe.com`
- PayPal: `paypal.com/(cgi-bin|v1|v2)/` or `ipn.paypal.com`
- SendGrid: `api.sendgrid.com`
- Mailgun: `api.mailgun.net`
- Twilio: `api.twilio.com`
- AWS SES: `email.<region>.amazonaws.com`
- Generic: JSON keys like `"webhook_url": "https://..."` or `"callback_url": "https://..."`

## Signal output

- **Title:** `DETECT: Webhook Parameter (<name>)` / `DETECT: Third-Party Service URL (<service>)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-webhook-integration:<host>:<path>:<slug>`

## False positive rate

**Low-Medium** — Webhook parameters in mutating requests are intentional URL-accepting inputs, making them reliable SSRF candidates. Third-party service URL detections may appear in legitimate API documentation or client-side SDK references.

## Next steps

For webhook parameters: test SSRF with out-of-band interaction payloads (Burp Collaborator, interactsh). Try internal IP ranges (127.0.0.1, 169.254.169.254) and cloud metadata endpoints. For exposed service URLs: examine surrounding context for leaked API keys, webhook secrets, or authentication tokens. Slack and Discord webhook URLs can be abused to send messages if not rotated.

## Community workflow overlap

None — no community workflow specifically targets webhook integration surfaces.
