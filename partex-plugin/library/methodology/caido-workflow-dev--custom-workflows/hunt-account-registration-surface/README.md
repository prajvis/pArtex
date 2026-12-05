# Account Registration Surface Detector

**ID:** `hunt-account-registration-surface`
**Category:** Authentication
**Kind:** Passive
**Colour:** `#a855f7`

## What it detects

Identifies pages that offer account registration or self sign-up functionality. This includes direct registration pages (detected via URL path, form fields, and page headings) and login pages that link to a registration endpoint. Self-registration is a key attack surface indicator — it means an attacker can create accounts to explore authenticated functionality, test for IDOR, privilege escalation, and business logic flaws.

## Detection criteria

- **Status code:** HTTP 200-399 responses only
- **Content type:** Only `text/html` responses
- **Body size guard:** Skips responses smaller than 100 bytes or larger than 500KB
- **URL path analysis:** Matches registration paths (`/register`, `/signup`, `/sign-up`, `/create-account`, `/join`, `/enroll`, `/onboarding`, `/get-started`, `/account/new`, `/auth/register`, etc.)
- **Page title and headings:** Checks `<title>` and `<h1>` for keywords like "create an account", "sign up", "register now", "join now", "get started", "start free trial"
- **Body keyword density:** Flags when 2+ registration keywords appear in the body
- **Form field analysis:** Detects password confirmation fields (`password_confirm`, `confirm_password`, `password2`), registration form actions, and signup submit buttons
- **Login-to-registration links:** On login pages, detects links/anchors pointing to registration endpoints
- **Confidence scoring:** Low (single weak signal), Medium (path match or 2+ body keywords), High (heading match, form fields detected, or 3+ signals)

## Signal output

- **Title:** `DETECT: Account Registration / Self Sign-Up Page` (direct) or `DETECT: Account Registration Available (Linked from Login)` (indirect)
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-account-registration-surface:<host>`

## False positive rate

**Low** — Registration pages have distinctive patterns (password confirmation fields, specific URL paths, explicit "sign up" language) that rarely appear on non-registration pages. The multi-signal approach and keyword density threshold reduce noise from pages that incidentally mention "account" or "register".

## Next steps

- Create a test account using the registration form
- Explore the authenticated attack surface for IDOR, privilege escalation, and business logic issues
- Test registration for lack of rate limiting, email enumeration, and weak password policies
- Check if registration bypasses invite-only restrictions or exposes admin functionality
- Look for mass assignment vulnerabilities in the registration endpoint (adding role=admin, is_admin=true, etc.)

## Community workflow overlap

**None** — no community workflows specifically detect account registration surface.
