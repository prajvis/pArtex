# Email Verification Guide

## Overview

`openhunt mail` reads bounty-platform verification emails through the **Nylas v3 API** (a single connected mailbox grant). Set the credentials once with `openhunt config` — it stores `secrets.json["nylas"] = {api_key, grant_id[, api_uri]}` (or export `NYLAS_API_KEY` / `NYLAS_GRANT_ID`).

Verification mail sent to your OpenHunt registration addresses (`@bugcrowdninja.com`, `@wearehackerone.com`, `@intigriti.me`, `@yeswehack.ninja`) surfaces in this one inbox. Identify the message you want by its `To:` address (the `+tag` you registered with) and/or its subject.

## `openhunt mail` commands

There are exactly three subcommands (pure stdlib, no per-mailbox argument, no flags):

| Command | Purpose |
|---|---|
| `openhunt mail list [N]` | Newest `N` message headers (default 15) |
| `openhunt mail read <id>` | Full body of message `<id>` (HTML auto-converted to text) |
| `openhunt mail search <term>` | Messages whose **subject** matches `<term>` |

`<id>` is the Nylas message id shown in `[...]` by `list` / `search`. There is **no** `--raw`/`--links` flag and **no** `count`/`delete`/`ls` subcommand.

### List recent messages

```bash
openhunt mail list        # newest 15 (default)
openhunt mail list 30     # newest 30
```

Example output (one line per message; `•` = unread):

```
• [a1b2c3d4e5] 2026-03-24 10:30  Verify your email address  From: noreply@target.com  To: jsmith+acmefree1@bugcrowdninja.com
  [f6g7h8i9j0] 2026-03-24 10:12  Welcome to Target App      From: hello@target.com    To: jsmith+acmefree1@bugcrowdninja.com
```

Copy the `[id]` of the message whose `To:` matches the address you registered.

### Read a message

```bash
openhunt mail read a1b2c3d4e5
```

Output — a header block, a blank line, then the decoded text body:

```
Subject: Verify your email address
From: noreply@target.com
To: jsmith+acmefree1@bugcrowdninja.com
Date: 2026-03-24 10:30

Welcome to Target App!

Please click the link below to verify your email:

https://target.com/verify?token=abc123def456

If you didn't create an account, you can safely ignore this email.
```

HTML emails are converted to text automatically — no raw mode is needed.

### Search by subject

```bash
openhunt mail search verify
openhunt mail search "confirm your account"
```

Output matches the `list` format (minus the unread marker). Subject-only match — it does not search the body.

## Extracting activation links

`read` prints the decoded text body, so pipe it through `grep`:

```bash
openhunt mail read <id> | grep -oiP 'https?://[^\s<>"]+(?:confirm|verif|activ|token|validate|approve)[^\s<>"]*'
```

Or in Python for tighter control:

```bash
openhunt mail read <id> | python3 -c "
import sys, re
text = sys.stdin.read()
for link in re.findall(r'https?://[^\s<>\"]+(?:confirm|verif|activ|token|validate)[^\s<>\"]*', text, re.I):
    print(link)
"
```

## Extracting OTP codes

```bash
# 4–8 digit codes (common OTP lengths)
openhunt mail read <id> | grep -oP '\b\d{4,8}\b' | head -3
```

For codes near verification context:

```bash
openhunt mail read <id> | python3 -c "
import sys, re
lines = sys.stdin.read().split('\n')
for i, line in enumerate(lines):
    if re.search(r'verif|code|otp|confirm|enter', line, re.I):
        # this line and the next two
        for j in range(max(0, i - 1), min(len(lines), i + 3)):
            for code in re.findall(r'\b\d{4,8}\b', lines[j]):
                print(code)
"
```

## Polling strategy

Verification email typically arrives within 5–30 seconds of form submission.

1. Wait ~10 seconds after submitting the form.
2. `openhunt mail list` (or `openhunt mail search verify`) — find the newest message whose `To:` matches your address.
3. `openhunt mail read <id>` — extract the link or OTP.
4. No matching message yet → wait another 10 seconds and re-list.
5. Repeat up to ~6 times (≈120 seconds total).
6. Still nothing after 120 seconds → troubleshoot (below).

```bash
# Read the newest message each cycle; stop when it looks like a verification email
for i in $(seq 1 6); do
    sleep 10
    id=$(openhunt mail list 2>/dev/null | grep -m1 -oP '\[\K[^]]+')   # newest message id
    if [ -n "$id" ]; then
        out=$(openhunt mail read "$id" 2>/dev/null)
        if echo "$out" | grep -qiE 'verify|confirm|activate|code'; then
            echo "$out"
            break
        fi
    fi
    echo "Attempt $i: no verification email yet..."
done
```

## Multiple registrations

Multiple accounts share the one inbox. Run `openhunt mail list` and read the message whose `To:` field matches the `+tag` address you used for each account.

## Troubleshooting

| Problem | Solution |
|---|---|
| `mail: configure secrets.json['nylas'] …` | Nylas `api_key`/`grant_id` not set — run `openhunt config` |
| `mail: Nylas API 401/403 …` | `api_key` or `grant_id` invalid/expired — re-check in `openhunt config` |
| No matching message | Not arrived yet — wait and re-run `openhunt mail list`; confirm the registration request succeeded (check the HTTP response) and the `To:` address is correct |
| Wrong / old message shown | `list` is newest-first — match on the `To:` address + subject, then `read <id>` |
| Link split across lines in HTML | Use the Python link extractor above; it scans the full decoded body |
