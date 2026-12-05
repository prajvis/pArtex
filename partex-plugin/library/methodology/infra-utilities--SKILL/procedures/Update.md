# Update Workflow

## Voice Notification

```bash
curl -s -X POST http://localhost:8888/notify \
  -H "Content-Type: application/json" \
  -d '{"message": "Running the Update workflow in the Browser skill to sync capabilities"}' \
  > /dev/null 2>&1 &
```

Running **Update** in **Browser**...

---

Verify browser tools are current and working.

## When to Use

- After `chrome-devtools-mcp` (npm package providing the `chrome-devtools` binary) releases a new version
- If browser tools fail unexpectedly
- Periodic capability check

## Steps

### 1. Check Versions

```bash
chrome-devtools --version
google-chrome --version || chromium --version
```

### 2. Verify chrome-devtools Works

```bash
# Start (or restart) the daemon.
# OpenHunt VM: skip — systemd unit openhunt-chrome-devtools owns the daemon
#   with profile-aware flags (see browser-session SKILL.md).
# Dev box quick test:
chrome-devtools start --headless true

# Open a test page
chrome-devtools new_page "https://example.com"

# Get snapshot
chrome-devtools take_snapshot

# Screenshot
chrome-devtools take_screenshot --filePath /tmp/update-test.png

# Close the page (daemon stays alive)
chrome-devtools close_page 1
```

### 3. Verify Headless Chrome Works (one-shot fallbacks)

```bash
google-chrome --headless=new --screenshot=/tmp/headless-test.png "https://example.com"
google-chrome --headless=new --dump-dom "https://example.com" | head -20
```

### 4. Verify BrowserAgent Works

```
Task(subagent_type="BrowserAgent", prompt="Navigate to https://example.com. Take a snapshot. Report page title.")
```

### 5. Core chrome-devtools Commands Reference

| Command | Purpose |
|---------|---------|
| `start [--headless ...]` | Start or restart the daemon |
| `status` | Check whether the daemon is running |
| `stop` | Stop the daemon |
| `new_page <url>` | Open URL in a new page |
| `navigate_page --url <url>` | Navigate the selected page |
| `list_pages` | List open pages with index + selection |
| `select_page <idx>` | Switch focus to a different page |
| `take_snapshot` | Accessibility tree with UIDs |
| `take_screenshot --filePath <path>` | Visual capture |
| `click <uid>` | Click element by UID |
| `fill <uid> "<value>"` | Fill input or select option |
| `type_text "<text>"` | Type text into focused input |
| `press_key "<key>"` | Press key |
| `hover <uid>` | Hover element |
| `handle_dialog accept|dismiss` | Handle JS alert/confirm/prompt |
| `evaluate_script "<fn>"` | Run JavaScript |
| `list_console_messages` | Read console output |
| `list_network_requests` | Read network activity |
| `close_page <idx>` | Close a single page |

### 6. Verify Stories and Recipes Directories

```bash
# Stories directory exists with YAML files
ls stories/*.yaml

# Recipes directory exists with template files
ls recipes/*.md
```

### 7. Validate Story Pipeline

```
# Quick validation: run one story from HackerNews.yaml
Task(subagent_type="UIReviewer", prompt="
  Validate Hacker News front page loads.
  URL: https://news.ycombinator.com
  Steps: 1. Wait for page to load.
  Assertions: 1. Page contains 'Hacker News'. 2. Story links are visible.
")
```

## Version Tracking

```
# Last sync: 2026-05-09
# Version: 4.0.0
# Primary tool: chrome-devtools CLI (provided by chrome-devtools-mcp npm package)
# Fallback: google-chrome --headless=new (one-shot DOM dumps / PDF print)
# Agents: BrowserAgent, UIReviewer (both use chrome-devtools internally)
# Headed mode: claude --chrome (Claude Code Chrome integration)
# Orchestration: ReviewStories (parallel story validation), Automate (recipe templates)
# Custom code: NONE
```
