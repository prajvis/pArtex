---
name: Form Fill
description: Fill out a form on a web page with provided field values
tool: chrome-devtools
defaults:
  submit: true
---

# Form Fill

1. `chrome-devtools new_page "{URL}"`
2. `chrome-devtools take_snapshot` to identify form fields and their UIDs
3. For each provided field, find the matching input by label/description and act on its UID:
   - Use `chrome-devtools fill <uid> "<value>"` for text inputs, textareas, email fields, and dropdown selects
   - Use `chrome-devtools click <uid>` for checkboxes and radio buttons
4. `chrome-devtools take_screenshot --filePath /tmp/openhunt-browser/form-filled.png` after filling all fields
5. If submit is {submit}, `chrome-devtools click <submit-button-uid>`
6. `chrome-devtools take_screenshot --filePath /tmp/openhunt-browser/form-result.png` of the result
7. `chrome-devtools close_page 1`

**Fields to fill** (provided as key-value pairs in PROMPT):

{PROMPT}

**Output:**
- Screenshot of filled form (before submit)
- Screenshot of result (after submit, if applicable)
- List of fields filled with their values
- Any errors encountered
