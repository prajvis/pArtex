# Helpdesk, Ticket Trick, and Email Interception — ATO

Three attack classes exploiting how companies route external email through helpdesk/collab systems. Each lets attacker intercept verification emails, trigger account deletion, or join internal workspaces — without inbox access.

---

## Part 1: Helpdesk Email Spoofing for ATO / Deletion

Many companies process account deletion/modification via helpdesk email (Zendesk, Freshdesk, Intercom, HelpScout). Without DMARC enforcement, attacker spoofs email from victim's address → support processes deletion, email change, or password reset.

Zendesk-like platforms accept incoming emails to create tickets. Ticket associated with sender's email → maps to user account. If account management handled via tickets:

1. Spoof email from victim's address to support email
2. Helpdesk creates ticket appearing from victim
3. Support processes request (deletion, email change, reset, 2FA removal)

### Step 1: Identify Vulnerable Helpdesk

```bash
site:support.*.com "delete my account" OR "close my account"
curl -s https://support.target.example.com | grep -i "zendesk\|freshdesk\|helpscout\|intercom"
dig target.example.com MX
```

### Step 2: Check Email Spoofing Protection

```bash
dig _dmarc.target.example.com TXT
dig target.example.com TXT | grep spf
# p=none → monitoring only, spoofing may succeed
# p=quarantine → may land in spam but delivered
# p=reject → attack blocked
# Missing → no policy, spoofing likely succeeds
```

### Step 3: Send Spoofed Email

```
From: victim@example.com
To: support@target.example.com
Subject: Please delete my account

I would like to permanently delete my account. Please confirm once done.
```

Same technique requests email address changes, password resets, 2FA removal, data export.

**Limitations:** Zendesk has built-in DMARC sender auth — must be explicitly enabled. Some companies require extra verification. SSO-based support portals not vulnerable.

---

## Part 2: Ticket Trick — Issue Tracker / Support Desk Email Interception

Business tools (Slack, Yammer, Teams, Workplace) authenticate employees by verifying ownership of `@company.com` email. Ticket Trick exploits helpdesks/issue trackers generating `@company.com` addresses for tickets — attacker receives domain-gated verification emails.

### Method A — Issue Tracker Email-In Address

GitLab Issues, GitHub Issues, Jira allow issue creation by emailing unique project address (e.g., `incoming+user/project@gitlab.com`). Attacker uses this when signing up for company's Slack → verification email arrives in public issue tracker.

### Method B — Support Desk SSO Without Email Verification

Attacker registers with `feedback@slack.com` on support portal → uses `support@company.com` to sign up for company's Slack → verification lands in support inbox visible to attacker.

### Attack Flow — Method A

```
# GitLab email-in: incoming+namespace/project@gitlab.com
# GitHub: notification reply addresses
# Jira: project@company.atlassian.net

# Sign up for Slack/Yammer using the issue tracker address
# Verification email creates new issue → read it, click link
```

### Issue Tracker Platforms

| Platform | Email-In Format |
|---|---|
| GitLab Issues | `incoming+namespace/project@gitlab.com` |
| GitHub Issues | Notification reply address |
| Jira Service Management | `project@company.atlassian.net` |
| Zendesk | `support@company.com` |
| Freshdesk | `support@company.freshdesk.com` |

**Reconnaissance:**

```bash
curl -s https://support.target.example.com/hc/en-us/requests/new
https://slack.com/signin/find  # Search by company domain
https://www.yammer.com/signup/
```

---

## Part 3: Google Groups Misconfiguration — Email Interception at Scale

Misconfigured Google Groups with public view/post permissions enable Ticket Trick at scale. Sign up to external services using company's public mailing list email → verification/reset email delivered to Google Groups.

### Method A: Public Mailing List (View + Post)

1. Find public mailing list at `groups.google.com/a/$domain/forum/`
2. Sign up for external service using `$listname@$domain`
3. Confirmation email arrives in public mailing list
4. Attacker reads, clicks link

### Method B: Search Result Snippet Leakage

Even when lists appear locked, search may expose email snippets around keywords — search for `password`, `reset`, `confirm`, `verification`, `token`.

### Attack Flow

```bash
# Discover public mailing lists
https://groups.google.com/a/$domain/forum/#!forumsearch/

# Sign up using list address:
https://slack.com/signin/find
https://www.yammer.com/signup/
https://twitter.com/account/begin_password_reset
https://www.facebook.com/login/identify/

# Read confirmation email
https://groups.google.com/a/$domain/forum/#!forum/$listname

# Search snippets for tokens
https://groups.google.com/a/$domain/forum/#!forumsearch/password
https://groups.google.com/a/$domain/forum/#!forumsearch/reset
```

Common vulnerable: `support@`, `contact@`, `info@`, `media@`, `brand@`, `team@`

---

## Attack Class Comparison

| Attack | Prerequisite | What Intercepted | Impact |
|---|---|---|---|
| Helpdesk email spoofing | DMARC `p=none`/missing | Support ticket | Account deletion, email change, 2FA removal |
| Ticket Trick (issue tracker) | Public issue tracker w/ email-in | Verification email as issue | Join workspace, bypass domain verification |
| Ticket Trick (support desk SSO) | Support portal w/o email verification | Verification email as ticket | Join workspace |
| Google Groups misconfiguration | Public Group view/post | Verification/reset email | Account creation, password reset on external services |
