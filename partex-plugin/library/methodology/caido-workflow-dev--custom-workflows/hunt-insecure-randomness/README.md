# Insecure Randomness

**ID:** `hunt-insecure-randomness`
**Category:** Miscellaneous High-Value
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies use of `Math.random()` in JavaScript responses where the surrounding code context suggests security-sensitive operations (token generation, session handling, CSRF nonce creation, etc.). `Math.random()` is not cryptographically secure and its output can be predicted or reconstructed from observed values. Only scans responses with JavaScript/ECMAScript content types. See `skills/insecure-randomness/`.

## Detection criteria

- Only triggers on responses where content-type includes `javascript` or `ecmascript`
- Searches for `Math.random()` within 200 characters of security-sensitive keywords: `token`, `session`, `csrf`, `nonce`, `secret`, `key`, `auth`, `password`, `salt`, `hash`, `uuid`, `guid`
- Higher confidence for weak patterns: `Math.random().toString(36)`, `Math.floor(Math.random()` in security context
- Confidence boosted when `crypto.getRandomValues` / `crypto.randomUUID` is NOT found in the same file (no secure alternative present)
- Does NOT flag `Math.random()` near animation/color/position keywords without security context

## Signal output

- **Title:** `DETECT: Insecure Randomness (Math.random near "<keyword>")`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-insecure-randomness:<host>:<path>`

## False positive rate

**Low-Medium** — The security keyword proximity check filters out most UI/animation uses of `Math.random()`. False positives can occur when security-related variable names appear near `Math.random()` that is actually used for non-security purposes (e.g., randomized UI element IDs named "token"). The absence of `crypto.getRandomValues` in the same file increases confidence.

## Next steps

Review the JavaScript source to confirm `Math.random()` is generating values used in security-sensitive contexts (session tokens, CSRF nonces, password reset links, API keys). If confirmed, the output is predictable — `Math.random()` uses a PRNG (xorshift128+ in V8) whose state can be recovered from a few observed outputs, allowing an attacker to predict future values.

## Community workflow overlap

None — no community workflow detects insecure randomness in JavaScript responses.
