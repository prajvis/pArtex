# MFA / OTP Surface Mapper

**ID:** `hunt-mfa-otp-surface-mapper`
**Category:** Authentication
**Kind:** Passive
**Colour:** `#a855f7`

## What it detects

Maps multi-factor authentication and one-time password attack surface by identifying MFA/OTP endpoint paths, OTP parameters in request bodies, MFA flags in API responses, leaked OTP values, missing rate limiting on verification endpoints, SMS OTP phone parameters, pre-MFA session cookies, and platform-specific MFA flows (AWS Cognito, Okta). Flags OTP resend endpoints with user ID parameters for IDOR testing. References `skills/multi-factor-authentication-bypass/`.

## Detection criteria

- MFA endpoint paths: `/otp`, `/mfa`, `/2fa`, `/totp`, `/verify`, `/confirm`, `/challenge`, `/backup-code`, `/two-factor`
- OTP parameters in POST/PUT bodies: `otp=`, `code=`, `pin=`, `totp=`, `mfa_code=`, `verification_code=`, `passcode=`
- MFA JSON response flags: `"mfa_required":true`, `"two_factor_enabled":true`, `"otp_required":true`
- OTP value leaked in response: `"otp":"123456"`, `"code":"789012"`
- Missing rate-limit headers (`X-RateLimit-*`, `Retry-After`) on MFA POST endpoints
- SMS OTP indicators: `phone_number=`, `phone=`, `mobile=` on MFA paths
- Pre-MFA session: `Set-Cookie` with session identifiers on MFA endpoints
- AWS Cognito MFA: `SOFTWARE_TOKEN_MFA`, `SMS_MFA`, `ChallengeName` in Cognito requests
- Okta MFA: `/api/v1/authn/factors`, `/api/v1/authn/verify`
- OTP resend with IDOR: `user_id` parameter on `/resend` endpoints

## Signal output

- **Title:** `DETECT: MFA/OTP Endpoint Path`, `DETECT: OTP/MFA Parameter in Request`, `DETECT: MFA Required Flag in Response`, `DETECT: OTP Value Leaked in Response`, `DETECT: No Rate Limiting on MFA Endpoint`, `DETECT: SMS OTP Phone Parameter`, `DETECT: Session Cookie Before MFA Completion`, `DETECT: AWS Cognito MFA Flow`, `DETECT: Okta MFA Endpoint`, `DETECT: OTP Resend with User ID (IDOR)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-mfa-otp-surface-mapper:<host>:<path>:<detection-type>`

## False positive rate

**Low-Medium** -- MFA path detection may fire on generic `/verify` or `/confirm` paths used for email verification or other non-MFA flows. OTP parameter detection is scoped to known parameter names to reduce noise. Rate-limit header absence is only flagged on confirmed MFA paths.

## Next steps

- Test OTP brute-force: enumerate 4-6 digit codes without lockout
- Check rate limiting: send rapid OTP verification requests
- Test MFA bypass: replay pre-MFA session token to skip second factor
- Test OTP reuse: submit same OTP multiple times
- Test SMS OTP IDOR: change phone number parameter to attacker-controlled number
- For Cognito: test MFA challenge downgrade from TOTP to SMS
- For Okta: test push notification fatigue attacks

## Community workflow overlap

No direct community workflow overlap. This workflow specifically targets the MFA/OTP verification layer rather than general authentication endpoints.
