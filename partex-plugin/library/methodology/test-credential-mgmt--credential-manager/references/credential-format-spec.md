# Credential File Format Specification

## Overview

Structured JSON storing test account credentials for bug bounty engagements. Single source of truth for all test-account auth data in an engagement.

This is a machine-readable contract, not a rigid validation schema. Downstream agents consume the file as JSON and may preserve or ignore extra fields. The only hard requirement for bootstrap is that the file parses as valid JSON. Top-level metadata keys are advisory; fixtures may use alternate alias names as long as the agent can read them.

Useful optional fields for the agent include sign-in hints such as `signInUrl` and `redirectHost` when the public target redirects to a separate in-scope login host.

**Location:** `${user_config.workspace}/config/credentials.json` (canonical) or `./credentials.json` (dev/validation only)

Created by bootstrap (from `configJson.credentials` in manifest) or manually by `credential-manager` skill.

## Canonical Shape

```json
{
  "program-alias": "string (advisory) — program slug / human alias",
  "bug-bounty-platform": "string (advisory) — bugcrowd | hackerone | intigriti | direct",
  "accounts": [
    {
      "label": "string (required) — unique identifier for the account",
      "target": "string (required) — base URL of the target application",
      "username": "string (required) — login username or email",
      "password": "string (required) — login password",
      "otp_secret": "string|null (required) — Base32 TOTP secret or null",
      "otp_uri": "string (optional) — full otpauth:// URI; set only when MFA uses non-default digits/period/algorithm",
      "role": "string (optional) — application role",
      "notes": "string (optional) — usage context"
    }
  ]
}
```

## Field Details

### Top-Level Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `program` | string | Yes | Short slug (e.g., `canva`, `spotify`, `github`). Match `scope.json` if available |
| `platform` | string | Yes | `bugcrowd`, `hackerone`, `intigriti`, or `direct` (private/self-hosted) |
| `accounts` | array | Yes | ≥1 entry |

### Account Fields

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `label` | string | Yes | Unique, lowercase with hyphens | Human-readable identifier |
| `target` | string | Yes | Valid URL with scheme | Base URL for this account's app |
| `username` | string | Yes | — | Email, username, or phone |
| `password` | string | Yes | — | Plaintext password |
| `otp_secret` | string\|null | Yes | Valid Base32 when non-null | TOTP secret; `null` if no MFA |
| `otp_uri` | string | No | Valid `otpauth://totp/...` when present | Full provisioning URI. Set only for non-default TOTP (digits≠6, period≠30s, or algorithm≠SHA1). Default TOTP is fully described by `otp_secret` alone — omit `otp_uri`. `openhunt totp gen` prefers `otp_uri` when present. |
| `role` | string | No | — | Account role/tier (`free`, `pro`, `admin`, `member`, `owner`) |
| `notes` | string | No | — | When/how to use this account |

### Label Conventions

| Label | Use Case |
|---|---|
| `primary-tester` | Default testing account |
| `secondary-tester` | Second account for horizontal access control testing |
| `team-admin` | Administrative role for privilege testing |
| `team-member` | Standard member role |
| `team-owner` | Owner role (highest privilege) |
| `free-user` | Free tier account |
| `pro-user` | Premium/paid tier account |
| `api-only` | Account used exclusively for API testing |

## TOTP Fields

`otp_secret` (Base32) and `otp_uri` (full `otpauth://` URI, set only for non-default digits/period/algorithm) carry MFA state; `openhunt totp gen` prefers `otp_uri` when present. For code-generation and secret-enrollment commands, see **Generating TOTP Codes** in the credential-manager `SKILL.md`.

## Example: Complete Credential File

```json
{
  "program": "canva",
  "platform": "bugcrowd",
  "accounts": [
    {
      "label": "primary-tester",
      "target": "https://www.canva.com",
      "username": "hunter@bugcrowdninja.com",
      "password": "T3st!ngP@ss2026",
      "otp_secret": null,
      "role": "free",
      "notes": "Free tier account for baseline testing"
    },
    {
      "label": "pro-tester",
      "target": "https://www.canva.com",
      "username": "hunter-pro@bugcrowdninja.com",
      "password": "Pr0T3st!ng2026",
      "otp_secret": "JBSWY3DPEHPK3PXP",
      "role": "pro",
      "notes": "Canva Pro trial for premium feature and media library testing"
    },
    {
      "label": "team-admin",
      "target": "https://www.canva.com",
      "username": "admin@bugcrowdninja.com",
      "password": "Adm!nT3st2026",
      "otp_secret": null,
      "role": "admin",
      "notes": "Team admin — global read access within team"
    },
    {
      "label": "team-member",
      "target": "https://www.canva.com",
      "username": "member@bugcrowdninja.com",
      "password": "M3mb3rT3st2026",
      "otp_secret": null,
      "role": "member",
      "notes": "Team member — for horizontal and vertical privilege testing against admin"
    }
  ]
}
```

## Validation Rules

Valid when:
1. Root has `program` (string), `platform` (string), `accounts` (array)
2. `platform` ∈ `bugcrowd`, `hackerone`, `intigriti`, `direct`
3. `accounts` ≥1 entry
4. Every account has `label`, `target`, `username`, `password`, `otp_secret`
5. All `label` values unique
6. All `target` valid URLs (`http://` or `https://`)
7. All `otp_secret` either `null` or valid Base32 (uppercase A-Z, digits 2-7, optional `=` padding)
8. `otp_uri` (when present) is a valid `otpauth://totp/...` URI carrying a `secret` param

```bash
# Check structure
jq 'has("program", "platform", "accounts") and (.accounts | length > 0)' ${user_config.workspace}/config/credentials.json

# Check for duplicate labels
jq '[.accounts[].label] | group_by(.) | map(select(length > 1)) | length == 0' ${user_config.workspace}/config/credentials.json

# List accounts summary (no secrets)
jq '.accounts[] | {label, target, role, has_otp: (.otp_secret != null)}' ${user_config.workspace}/config/credentials.json
```
