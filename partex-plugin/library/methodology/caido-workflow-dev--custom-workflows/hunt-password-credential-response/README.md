# Password / Credential in Response

**ID:** `hunt-password-credential-response`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies passwords, secrets, and credential material in HTTP response bodies including JSON credential fields (password, secret, apiKey, access_token), PEM private keys and certificates, database connection strings (MongoDB, MySQL, PostgreSQL, Redis, JDBC), AWS access keys and secret keys, password hashes (bcrypt, SHA-256/512 crypt), Firebase configurations with API keys, and common service credential patterns. References `skills/` and `skills/api-key-leaks/`.

## Detection criteria

- JSON fields: `password`, `passwd`, `secret`, `private_key`, `privateKey`, `credentials`, `apiKey`, `api_key`, `access_token`, `refresh_token`, `client_secret`, `encryption_key`, `master_key` (with non-empty values)
- PEM headers: `-----BEGIN RSA PRIVATE KEY-----`, `-----BEGIN PRIVATE KEY-----`, `-----BEGIN EC PRIVATE KEY-----`, `-----BEGIN DSA PRIVATE KEY-----`, `-----BEGIN OPENSSH PRIVATE KEY-----`
- PEM certificates: `-----BEGIN CERTIFICATE-----` (lower severity)
- Database connection strings: `mongodb://`, `mysql://`, `postgres://`, `redis://`, `jdbc:`
- AWS access key ID: `AKIA[0-9A-Z]{16}` pattern
- AWS secret access key: `aws_secret_access_key` with 40-character value
- Password hashes: `$2a$`/`$2b$`/`$2y$` (bcrypt), `$6$` (SHA-512 crypt), `$5$` (SHA-256 crypt)
- Firebase config: `apiKey` matching `AIza[A-Za-z0-9_-]{35}` with `firebase` in response
- Generic secrets: `smtp_password`, `db_password`, `jwt_secret`, `github_token`, `stripe_sk`, etc.

## Signal output

- **Title:** `DETECT: Credential Field in JSON Response`, `DETECT: Private Key in Response`, `DETECT: Certificate in Response`, `DETECT: Database Connection String in Response`, `DETECT: AWS Access Key in Response`, `DETECT: AWS Secret Access Key in Response`, `DETECT: Password Hash in Response`, `DETECT: Firebase Config with API Key`, `DETECT: Secret Value in Response`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-password-credential-response:<host>:<path>:<detection-type>`

## False positive rate

**Low** — Detection patterns are specific and require both field names and non-empty values. PEM headers and AWS key patterns are structurally unique. Binary content types are excluded to avoid false matches.

## Next steps

- Verify exposed credentials are valid and active
- Check if the endpoint requires authentication (unauthenticated credential exposure is critical)
- Test for additional credential endpoints using discovered patterns
- For AWS keys: use enumerate-iam to determine permissions
- For database connection strings: test network accessibility of the database host
- For private keys: identify what the key is used for (TLS, SSH, signing)
- Report as high/critical severity if credentials are valid and accessible without authentication

## Community workflow overlap

No direct community workflow overlap. This workflow focuses on credential material in response bodies rather than request-side parameter detection.
