---
name: Summarize Page
description: Navigate to a URL and extract a summary of the page content
tool: BrowserAgent
defaults:
  format: markdown
---

# Summarize Page

1. `chrome-devtools new_page "{URL}"`
2. `chrome-devtools take_snapshot` to get page content
3. Extract the main content area (ignore navigation, headers, footers)
4. Summarize in {format} format
5. `chrome-devtools close_page 1`

**Output requirements:**
- Title of the page
- Main content summary (3-5 bullet points)
- Key links or calls to action found
- Word count estimate of main content

{PROMPT}
