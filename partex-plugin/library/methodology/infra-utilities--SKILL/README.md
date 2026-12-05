# Browser — CLI-First Browser Automation

**`chrome-devtools` CLI for multi-step work. Headless Chrome direct for one-shot DOM dumps / PDF print. BrowserAgent only when AI reasoning is needed.**

## Architecture

| Tier | Tool | Tokens | When |
|------|------|--------|------|
| **1** | `chrome-devtools` CLI | 0 | Multi-step interaction (navigate, click, fill, assert) |
| **1b** | Headless `google-chrome` direct | 0 | DOM dumps, PDF print (gaps in chrome-devtools) |
| **2** | BrowserAgent / UIReviewer | ~30K | AI needs to decide what to do next |
| **3** | Headed Chrome (`claude --chrome`) | 0 | Authenticated sessions, extensions |

## Quick Start

```bash
# Start the daemon once (idempotent).
# OpenHunt VM: skip — daemon owned by systemd openhunt-chrome-devtools
#   (see ../browser-session/SKILL.md for canonical launch). Dev-box example:
chrome-devtools start --headless false

# One-shot screenshot
chrome-devtools new_page "https://example.com"
chrome-devtools take_screenshot --filePath /tmp/shot.png
chrome-devtools close_page 1

# Multi-step session
chrome-devtools new_page "https://example.com"
chrome-devtools take_snapshot                              # Get element UIDs
chrome-devtools click "1_4"                                # Click by UID
chrome-devtools take_screenshot --filePath /tmp/demo.png
chrome-devtools close_page 1                               # ALWAYS close pages

# Verify a web app change
chrome-devtools new_page "http://localhost:3000"
chrome-devtools take_screenshot --filePath /tmp/verify.png
# Read /tmp/verify.png with Read tool for visual inspection
chrome-devtools close_page 1
```

## Key Concepts

### Single Daemon, Many Pages
The `chrome-devtools` daemon runs once per user. Open multiple pages with `new_page`; switch focus with `select_page`. State (selected page, snapshot UIDs, console buffer) persists across commands. **Always close pages when done — orphaned tabs leak memory.**

### UID-Based Interaction
`take_snapshot` returns an accessibility tree with UIDs (`1_4`, `1_12`). Use these UIDs for `click`, `fill`, `hover`, `evaluate_script --args` — more reliable than CSS selectors.

### Zero Custom Code
Zero custom code — no TypeScript wrappers, no custom classes. Everything uses standard CLI tools:
- `chrome-devtools` — daemon, snapshots, UID-based interaction (provided by the `chrome-devtools-mcp` npm package)
- `google-chrome --headless=new` — DOM dumps, PDF print (gaps in chrome-devtools)

## Requirements

- `chrome-devtools-mcp` (`sudo npm install -g chrome-devtools-mcp`) — provides the `chrome-devtools` binary
- Google Chrome / Chromium (the daemon launches Chrome under the hood)

## Files

| File | Purpose |
|------|---------|
| `SKILL.md` | Full skill documentation with decision tree and workflow routing |
| `stories/` | YAML user story definitions for UIReviewer validation |
| `stories/README.md` | Story format documentation and conventions |
| `stories/HackerNews.yaml` | Example: Hacker News front page validation |
| `stories/ExampleApp.yaml` | Template: localhost app testing patterns |
| `recipes/` | Parameterized Markdown workflow templates |
| `recipes/README.md` | Recipe format documentation |
| `recipes/SummarizePage.md` | Recipe: extract page content summary |
| `recipes/ScreenshotCompare.md` | Recipe: before/after visual comparison |
| `recipes/FormFill.md` | Recipe: fill form fields with provided data |
| `procedures/ReviewStories.md` | Orchestrator: fan out stories to parallel UIReviewers |
| `procedures/Automate.md` | Template engine: load and execute recipes |
| `procedures/Update.md` | Version check and verification workflow |
| `~/.claude/agents/BrowserAgent.md` | AI-driven browser agent definition |
| `~/.claude/agents/UIReviewer.md` | User story validation agent definition |

## Related

- [chrome-devtools-cli skill](${CLAUDE_PLUGIN_ROOT}/skills/chrome-devtools-cli/SKILL.md) — full command reference
- [chrome-devtools-mcp on GitHub](https://github.com/ChromeDevTools/chrome-devtools-mcp) — upstream npm package
