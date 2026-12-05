---
name: credential-manager
description: "Manage program-specific test creds for bug bounty. R/W/validate ${user_config.workspace}/config/credentials.json. Multi-account (free/pro/admin/member), TOTP for MFA, Caido session setup. Keywords: credentials, login, OTP, TOTP, MFA, test accounts."
tags: [worker]
---

# Credential Manager — Program Test Account Management

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

Manages test credentials for bug bounty engagements. Handles read/write/use of credentials in standardized JSON format at well-known path. All agents needing target auth use this skill.

---

## Credential File Location

| Environment | Path |
|---|---|
| Workspace (canonical) | `${user_config.workspace}/config/credentials.json` |
| Local testing / validation | `./credentials.json` in current working directory |

Workspace path is canonical. Local fallback only for skill dev and dry-run testing. Always check the workspace path first.

---

## Reconnaissance & Detection

### Finding Existing Credentials

At engagement start or when auth needed:

1. Check if `${user_config.workspace}/config/credentials.json` exists
2. If not, check `./credentials.json` in current working directory
3. If found, read and validate against format spec
4. If not found, prompt user for credentials (see [Creating Credentials](#creating-credentials))

### Validating the Credential File

After reading, verify:

- File parses as valid JSON
- `accounts` array exists with at least one entry
- Each account has required fields: `label`, `target`, `username`, `password`, `otp_secret`
- No two accounts share same `label`
- All `otp_secret` values are `null` or valid Base32 strings

If validation fails, report specific error and ask user to correct.

---

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|---|---|---|
| No credential file found on VM | Prompt user for credentials and create file | [credential-format-spec.md](references/credential-format-spec.md) |
| Credential file exists and valid | Read and select appropriate account for task | [credential-format-spec.md](references/credential-format-spec.md) |
| Target login requires MFA/TOTP | `openhunt totp gen <label>` — code from account's `otp_secret`/`otp_uri` | [credential-format-spec.md](references/credential-format-spec.md) |
| Testing access control or privilege escalation | Use multiple accounts with different roles | [credential-format-spec.md](references/credential-format-spec.md) |
| Account's `otp_secret` is null but MFA required | Get OTP secret/`otpauth://` URI → `openhunt totp add <label> --uri "otpauth://totp/<label>?secret=<base32>"` (or `--secret "<base32>"`) | [credential-format-spec.md](references/credential-format-spec.md) |
| Login fails with stored credentials | Report failure, do NOT brute force or guess alternatives | [credential-format-spec.md](references/credential-format-spec.md) |

---

## Methodology

### Reading Credentials

Read and parse:

```bash
cat ${user_config.workspace}/config/credentials.json
```

Extract specific account by label via `jq`:

```bash
jq '.accounts[] | select(.label == "primary-tester")' ${user_config.workspace}/config/credentials.json
```

List all accounts:

```bash
jq '.accounts[] | {label, target, role, notes}' ${user_config.workspace}/config/credentials.json
```

### Creating Credentials

When no file exists and user provides credentials, create file. Gather from user:

1. **Program name** — program slug (e.g., `canva`, `spotify`)
2. **Platform** — `bugcrowd`, `hackerone`, `intigriti`, or `direct`
3. **For each account:**
   - Label (unique identifier like `primary-tester`, `admin`, `member`)
   - Target URL (base URL of application)
   - Username/email
   - Password
   - OTP secret (Base32 string, or null if no MFA)
   - Role (optional, e.g., `free`, `pro`, `admin`, `member`)
   - Notes (optional context)

Write file:

```bash
mkdir -p ${user_config.workspace}/config
```

Then use Write tool to create `${user_config.workspace}/config/credentials.json` with structure:

```json
{
  "program": "<program-slug>",
  "platform": "<platform>",
  "accounts": [
    {
      "label": "<unique-label>",
      "target": "<base-url>",
      "username": "<username-or-email>",
      "password": "<password>",
      "otp_secret": "<base32-secret-or-null>",
      "role": "<role>",
      "notes": "<context>"
    }
  ]
}
```

Set restrictive permissions:

```bash
chmod 600 ${user_config.workspace}/config/credentials.json
```

### Updating Credentials

To add or modify account, read existing file, change, write back. Never partially overwrite — always read-modify-write entire file to avoid corruption.

### Generating TOTP Codes

Account has non-null `otp_secret` → generate code at moment of login via `openhunt totp`. Reads secret by label, honors stored non-default params (`otp_uri`), keeps secret off command line / shell history / chat:

```bash
openhunt totp gen <label> | jq -r .code
```

Ad-hoc secret/URI (no file lookup):

```bash
openhunt totp gen --secret "<base32>"
openhunt totp gen --uri "otpauth://totp/<label>?secret=<base32>&digits=8&algorithm=SHA256"
```

TOTP rotates every 30s. Fresh code per auth — never cache/reuse. Rejected → wait next window.

Store a newly enrolled secret onto an existing account (read-modify-write, chmod 600):

```bash
openhunt totp add <label> --uri "otpauth://totp/..."   # parses digits/period/algorithm
openhunt totp add <label> --secret "<base32>"          # default 6/30/SHA1
```

`oath-toolkit` (`oathtool`) backs `openhunt totp` (install via `openhunt setup-tools`) — always use `openhunt totp` (secret stays off `ps`/shell history), never raw `oathtool`. Non-default params: `openhunt totp gen --secret "<base32>" --digits 8 --algorithm sha256`.

### Selecting the Right Account

Match account to test scenario:

| Test Scenario | Account Selection |
|---|---|
| General vulnerability testing | `primary-tester` or first account in list |
| Admin panel / admin-only features | Account with `role: "admin"` |
| Privilege escalation (vertical) | Compare `admin` vs `member` or `free` accounts |
| Privilege escalation (horizontal) | Two accounts at same role level |
| IDOR / access control bypass | Two accounts, attempt cross-resource access |
| Premium/paid feature bypass | Compare `pro`/`paid` vs `free` accounts |
| MFA bypass testing | Account with non-null `otp_secret` |

When specialist subagent dispatched by director, dispatch brief should specify account label(s) to use. If unspecified, default to first account in list.

### Authenticated Session Setup via Caido

All authenticated requests MUST flow through Caido so session tokens, cookies, auth headers captured in HTTP History. Standard flow:

1. Read credentials for required account
2. Account has `otp_secret`/`otp_uri` → `openhunt totp gen <label>` for fresh code
3. Login via Caido (using `caido-mode` skill's HTTP request capabilities)
4. Extract session tokens/cookies from login response
5. Use session for subsequent testing — Caido captures everything automatically

Do NOT store session tokens in credential file. Sessions ephemeral, managed by Caido.

---

## Tool Usage

| Tool | When to Use |
|---|---|
| `Read` | Read credential file contents |
| `Write` | Create or fully replace credential file |
| `Edit` | Update specific fields in existing credential file |
| `Bash` (`openhunt totp`) | Generate TOTP codes by label + store OTP secrets (`oathtool`-backed) |
| `Bash` (`jq`) | Query specific accounts or fields from credential file |
| `Bash` (`chmod`) | Set file permissions after creating credential file |

---

## Anti-Patterns

- **Never log or echo passwords** to stdout, files, chat. Read programmatically and pass directly to login flows.
- **Never cache TOTP codes.** Generate fresh at moment of use.
- **Never brute force.** If credentials fail, report error — don't retry with variations.
- **Never store session tokens in credentials.json.** Sessions ephemeral, belong in Caido.
- **Never modify credentials without reading first.** Always read-modify-write to prevent data loss.
- **Never hardcode credentials in SKILL.md, scripts, agent prompts.** Always read from credential file at runtime.

---

## Cross-References

- finding-handoff (`${CLAUDE_PLUGIN_ROOT}/skills/finding-handoff/SKILL.md` or `${CLAUDE_PLUGIN_ROOT}/skills/finding-handoff/SKILL.md`) — findings reference which account used during testing
- hunt-manager (`${CLAUDE_PLUGIN_ROOT}/skills/hunt-manager/SKILL.md` or `${CLAUDE_PLUGIN_ROOT}/skills/hunt-manager/SKILL.md`) — ledger tracks accounts used on which targets
- bug-triage-methodology (`${CLAUDE_PLUGIN_ROOT}/skills/bug-triage-methodology/SKILL.md` or `${CLAUDE_PLUGIN_ROOT}/skills/bug-triage-methodology/SKILL.md`) — triage evidence notes which account role demonstrated vuln
- exploit-chaining (`${CLAUDE_PLUGIN_ROOT}/skills/exploit-chaining/SKILL.md` or `${CLAUDE_PLUGIN_ROOT}/skills/exploit-chaining/SKILL.md`) — multi-account chains (e.g., IDOR → ATO) require coordinated credential use
