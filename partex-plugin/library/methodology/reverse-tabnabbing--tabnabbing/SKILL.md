---
name: tabnabbing
description: "Test reverse tabnabbing via target=\"_blank\" without rel=\"noopener\" — window.opener redirects original tab to phishing. Use when target=_blank missing noopener, window.opener abuse, user-generated links, external link surfaces, window.open() calls."
tags: [worker]
---

# Tabnabbing

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

Reverse tabnabbing: attacker-controlled page opened via `target="_blank"` redirects opener tab to phishing page using `window.opener.location`.

## Reconnaissance & Detection

- ID user-generated content areas where users post external links (forums, comments, bios, rich-text editors)
- Check JS for `window.open()` calls opening external URLs without `noopener` in features string
- Note authenticated pages users view before clicking links — phishing redirect targets

## Caido HTTPQL Presets

Pre-imported preset aliases surface this skill's attack surface, detection signals, and exploitability markers in Caido HTTP history. See [references/caido-httpql-presets.md](references/caido-httpql-presets.md) for alias inventory. Query with `preset:"<alias>"` in Caido HTTPQL panel.

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|------------------------|-----------|-----------|
| `<a target="_blank">` with no `rel` attribute | Reverse tabnabbing via opener redirect | [tabnabbing-overview.md](references/tabnabbing-overview.md) |
| `<a target="_blank" rel="">` (empty rel) | Reverse tabnabbing via opener redirect | [tabnabbing-overview.md](references/tabnabbing-overview.md) |
| User-generated content renders `target="_blank"` links | Attacker-posted link tabnabbing | [tabnabbing-overview.md](references/tabnabbing-overview.md) |
| `window.opener` returns non-null in new tab console | Opener accessible — exploitation confirmed | [tabnabbing-overview.md](references/tabnabbing-overview.md) |
| `window.opener` returns `null` | Modern browser applied noopener automatically | Check same-origin links; test in older browsers |
| All `target="_blank"` links have `rel="noopener"` | Application correctly remediated | Document as informational only |

## Methodology

1. **Map and audit link surfaces** — Enum `target="_blank"` links across app-generated and user-controlled content; flag those missing `rel="noopener"`
2. **Confirm opener accessibility** — Click flagged link, run `window.opener` in new tab console; non-null Window object confirms exploitability
3. **Demonstrate phishing redirect** — Host page with `window.opener.location = "https://attacker.example.com/phishing"`, trigger link, show original tab redirects
4. **Document and rate** — Affected page, link source, opener confirmation, redirect demo; typically P4 low, escalates to P3 on high-value auth pages with broad user reach

> **Adapt to context.** Methodology is preferred starting framework, not rigid checklist. Use target-specific knowledge — architecture, framework, observed behaviour, prior findings — to re-prioritise, skip steps, modify techniques. If documented techniques yield nothing, step back: target's tech stack, unusual behaviours, untested attack variations applicable to this vuln class? Generate and test hypotheses before concluding.

## Technique Reference Index

### Core Technique Guides

| Reference | Covers |
|-----------|--------|
| [tabnabbing-overview.md](references/tabnabbing-overview.md) | Exploit flow, vulnerable patterns, attacker page code, detection, remediation |

## Cross-References

- [`poc-testing`](../poc-testing/SKILL.md) — host attacker landing page that rewrites `window.opener.location`.
