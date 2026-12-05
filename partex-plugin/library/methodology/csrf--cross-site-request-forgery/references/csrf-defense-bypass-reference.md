# CSRF Defense Bypass Comprehensive Reference

## CSRF Token Defense

### Requirements

- **High entropy** — CSPRNG, seeded with timestamp + static secret
- **Session-bound** — stored server-side, bound to authenticated user
- **Validated on every request** — before action executes; absent = invalid
- **All HTTP methods** — many skip non-POST
- **Not in cookie** — cookie defeats defense (auto-sent on cross-origin)

### Transmission Options

| Method | Risk |
|---|---|
| Hidden form field (POST) | Correct — travels in body |
| URL query string | Logged, leaked via Referer — avoid |
| Custom header (`X-CSRF-Token`) | Effective for XHR-only; forms can't send custom headers |
| Cookie | Defeats defense |

Place token fields early in HTML — before user-controlled content.

### Common Token Bypasses

1. **POST→GET** — many frameworks only validate on POST
2. **Remove token entirely** — server short-circuits on absent parameter
3. **Arbitrary/blank token** — some verify only presence, not match
4. **Another user's valid token** — account-scoped instead of session-scoped
5. **Cookie-token swap** — double-submit without server-side session check; plant cookie via subdomain XSS, CRLF, or same-site subdomain control

---

## SameSite Cookie Attribute

Operates at **registrable domain level** — not origin. `app.example.com` and `api.example.com` are same-site.

| Value | Behavior | CSRF Protection |
|---|---|---|
| `Strict` | Never sent cross-site including top-level GET | Strongest |
| `Lax` | Sent on top-level GET navigation; not on fetch/XHR/img/iframe | Moderate |
| `None` | Always sent; requires `Secure` | None |

Chrome 80+ applies `Lax` to cookies without explicit attribute.

### Lax Gap: GET-Based CSRF

`SameSite=Lax` allows cookies on **top-level GET navigations**. Any GET that changes state = CSRF-vulnerable even with Lax.

### Same-Site vs. Cross-Site

SameSite boundary = registrable domain (public suffix + one label). `app.victim.com` and `evil.victim.com` = **same-site**. Subdomain XSS on `static.victim.com` → can send requests carrying `SameSite=Strict` cookies from `app.victim.com`.

---

## Custom Request Header Defense

Requiring `X-Requested-With: XMLHttpRequest` or `X-CSRF-Token` leverages CORS enforcement.

**Limitations:**
- HTML `<form>` submissions can't carry custom headers — form-based endpoints unprotected
- Permissive CORS → preflight succeeds, protection nullified

---

## Referer Header Validation and Bypass

### Bypass: Substring Check

```
https://attacker.com/?victim.com
```

Referer contains `victim.com` as query param → naive check passes.

### Bypass: Suppress Referer

```html
<meta name="referrer" content="never">
```

If server rejects *wrong* but accepts *absent* Referer → stripping bypasses.

---

## Why CSRF Tokens Don't Prevent Clickjacking

Clickjacking frames **legitimate application page**. Request originates from legitimate origin. Browser sends session cookie normally. CSRF token present and valid — issued by real page inside iframe. Needs separate defense: `X-Frame-Options: DENY` or `frame-ancestors 'none'`.

---

## Defense Hierarchy

| Defense | Strength | Key Weakness |
|---|---|---|
| CSRF token (session-bound, all methods) | High | Token tied to cookie not session; GET not validated |
| `SameSite=Strict` | High | Same-site subdomain attacks bypass |
| `SameSite=Lax` (explicit) | Moderate | GET-based CSRF still works |
| `SameSite=Lax` (browser default) | Moderate | Inconsistent across browsers |
| Custom request header | Moderate | Form endpoints unprotected; permissive CORS nullifies |
| Referer validation | Low | Substring check bypass; no-referrer suppression |
| `X-Frame-Options` / `frame-ancestors` | Clickjacking only | Doesn't address CSRF |
