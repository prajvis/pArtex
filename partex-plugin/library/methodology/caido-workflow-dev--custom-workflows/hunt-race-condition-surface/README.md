# Race Condition Surface

**ID:** `hunt-race-condition-surface`
**Category:** Access Control
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies state-changing requests that contain parameters or patterns susceptible to race condition exploitation. Flags financial operations, quantity manipulation, single-use code redemption, OTP brute-force vectors, missing idempotency keys, ETag-based TOCTOU indicators, rate limiting on sensitive endpoints, and server-side limit enforcement messages. See `skills/race-condition/`.

## Detection criteria

- State-changing HTTP methods only: POST, PUT, PATCH, DELETE
- Financial parameters (`amount`, `price`, `total`, `balance`, `credits`, `payment`, `charge`, `refund`, `transfer`, `withdraw`, `deposit`) in query or body
- Quantity parameters (`quantity`, `qty`, `count`, `seats`, `units`, `limit`) in query or body
- Redemption parameters (`coupon`, `voucher`, `code`, `promo`, `discount`, `gift_card`, `referral`, `invite_code`, `reward`) in query or body
- Auth one-time parameters (`otp`, `pin`, `totp`, `verify_code`, `confirmation_code`, `mfa_code`) in query or body
- Missing `Idempotency-Key` header on financial endpoint paths (`/pay`, `/checkout`, `/purchase`, `/order`, etc.)
- ETag header present alongside sensitive parameters (TOCTOU indicator)
- Rate limiting headers present on race-sensitive endpoints (bypassable with concurrent requests)
- Limit enforcement messages in body: "already used", "limit reached", "quota exceeded", "insufficient", "duplicate", "only one per"

## Signal output

- **Title:** `DETECT: Race Condition Surface — <type>`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-race-condition-surface:<host>:<method>:<path>:<slug>`

## False positive rate

**Medium** — Financial and redemption parameter detection is high-confidence. Quantity parameters and rate limiting headers may appear on non-sensitive endpoints. Limit enforcement messages could appear in non-race-relevant contexts.

## Next steps

Send 10-20 concurrent requests using turbo-intruder or the single-packet attack technique to test if the server processes duplicate operations. For financial endpoints, verify if balances change more than expected. For redemption endpoints, check if codes can be used multiple times. For OTP endpoints, test if concurrent guesses bypass lockout.

## Community workflow overlap

None.
