---
name: Screenshot Compare
description: Take before and after screenshots of a URL for visual comparison
tool: chrome-devtools
defaults:
  viewport: 1440x900
  wait: 2000
---

# Screenshot Compare

1. `chrome-devtools emulate --viewport "{viewport}"`
2. `chrome-devtools new_page "{URL}"` (this opens a new page; daemon survives across calls)
3. Wait {wait}ms for page to settle (`sleep $(({wait}/1000))`)
4. `chrome-devtools take_screenshot --filePath /tmp/openhunt-browser/compare/before.png`
5. `chrome-devtools close_page 1`

6. **Make the change** (user provides instructions via PROMPT)

7. `chrome-devtools new_page "{URL}"` (fresh page after the change)
8. Wait {wait}ms for page to settle (`sleep $(({wait}/1000))`)
9. `chrome-devtools take_screenshot --filePath /tmp/openhunt-browser/compare/after.png`
10. `chrome-devtools close_page 1`

11. Present both screenshots side by side for comparison

**Output:**
- Before screenshot path
- After screenshot path
- Summary of visible differences

{PROMPT}
