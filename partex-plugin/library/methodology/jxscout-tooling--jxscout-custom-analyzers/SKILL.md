---
name: jxscout-custom-analyzers
description: "Create custom jxscout analyzers (regex, derived, script), retrigger. Use for code patterns across JS files, new match kinds, semgrep AST rules, extending jxscout static analysis."
---

# jxscout Custom Analyzers

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

jxscout supports custom analyzers added to project's config. Run alongside built-in analyzers, generate new match kinds appearing in VS Code extension and queryable via `get-matches`.

Three types: **regex**, **derived**, **script**. All configured in project's `settings.jsonc` under `analyzer > custom_analyzers`.

## Prerequisites

`JXSCOUT_PROJECT_NAME` env var must be set. Project settings at `<working_directory>/settings.jsonc`. All commands use `jxscout-pro-v2 -c` (client mode).

## Choosing the right analyzer type

For JS/TS code pattern matching (function calls, assignments, data flow, control structures), **prefer AST-based analysis via script analyzers** (e.g. semgrep) over regex. Regex works for simple literal patterns -- hardcoded URLs, API keys, specific strings -- but fragile for code constructs (misses variations in whitespace, formatting, nesting, comments).

Rule of thumb:
- **Regex**: simple string patterns not depending on code structure
- **Derived**: narrowing down existing match kind by value
- **Script (semgrep)**: anything involving code semantics -- function calls, assignments, data flow, missing checks

## Analyzer types

### Regex analyzer

Pattern-matches source code with one or more regexes. Good for simple literal patterns (URLs, API keys, specific strings) but fragile for code constructs.

```json
{
  "analyzer": {
    "custom_analyzers": {
      "sensitive_fetch": {
        "enabled": true,
        "type": "regex",
        "file_types": ["js", "reversed_source"],
        "match_kind": "sensitive_fetch",
        "regex_list": ["fetch\\s*\\([^)]*\\/api\\/admin", "fetch\\s*\\([^)]*\\/internal"]
      }
    }
  }
}
```

- `file_types`: which files to scan -- `js`, `html`, `reversed_source`
- `match_kind`: kind string for generated matches
- `regex_list`: array of regex patterns

### Derived analyzer

Filters existing match kind to create new, more specific one. Useful for flagging specific values within broader match kind.

```json
{
  "analyzer": {
    "custom_analyzers": {
      "admin_paths": {
        "enabled": true,
        "type": "derived",
        "file_types": ["js", "html", "reversed_source"],
        "original_match_kind": "path",
        "new_match_kind": "admin_path",
        "regex_list": [".*admin.*", ".*internal.*", ".*debug.*"]
      }
    }
  }
}
```

- `original_match_kind`: source match kind to derive from
- `new_match_kind`: new match kind to create
- `regex_list`: any regex matches original value → derived match created
- `preprocess_script`: optional script receiving match value on stdin, outputs transformed value (or nothing to skip)

### Script analyzer

Runs arbitrary script receiving file paths on stdin, outputs matches as JSON. Most flexible -- use for complex analysis like AST-based pattern matching.

```json
{
  "analyzer": {
    "custom_analyzers": {
      "semgrep_postmessage": {
        "enabled": true,
        "type": "script",
        "file_types": ["js", "reversed_source"],
        "script": "$JXSCOUT_PROJECT_DIR/scripts/semgrep_to_jxscout.sh --rule $JXSCOUT_PROJECT_DIR/semgrep/postmessage.yaml --kind postmessage_handler"
      }
    }
  }
}
```

Script receives file paths on stdin (one per line) and must output JSON array:

```json
[
  {
    "kind": "postmessage_handler",
    "value": "window.addEventListener('message', function(e) { ... })",
    "start": { "line": 10, "column": 0 },
    "end": { "line": 15, "column": 1 }
  }
]
```

`$JXSCOUT_PROJECT_DIR` and `$JXSCOUT_PROJECT_NAME` available as env vars in all scripts.

## Using semgrep for JS analysis

When semgrep available + you need to find JS/TS code patterns, prefer it over regex. Semgrep uses AST-based matching, far more accurate for code patterns (function calls, assignments, data flow) than regex.

### 1. Create a semgrep rule

Create YAML rule file in project (e.g. `semgrep/postmessage_no_origin.yaml`):

```yaml
rules:
  - id: postmessage-no-origin-check
    message: postMessage handler without origin check
    pattern: |
      window.addEventListener("message", function($EVENT) {
        ...
      })
    languages: [javascript, typescript]
    severity: WARNING
```

### 2. Create the wrapper script

Create `scripts/semgrep_to_jxscout.sh` in project dir. Converts semgrep JSON output to jxscout match format:

```bash
#!/usr/bin/env bash
set -euo pipefail

RULE_PATH=""
KIND=""

while [[ $# -gt 0 ]]; do
  case $1 in
    -r|--rule) RULE_PATH="$2"; shift 2 ;;
    -k|--kind) KIND="$2"; shift 2 ;;
    *) echo "Usage: $0 -r|--rule <rule_path> -k|--kind <kind> (file paths on stdin)" >&2; exit 1 ;;
  esac
done

[[ -n "$RULE_PATH" ]] || { echo "Missing -r|--rule <path>" >&2; exit 1; }
[[ -n "$KIND" ]] || { echo "Missing -k|--kind <kind>" >&2; exit 1; }

FILES=()
while IFS= read -r line || [[ -n "$line" ]]; do
  [[ -n "$line" ]] && FILES+=("$line")
done

[[ ${#FILES[@]} -gt 0 ]] || { echo "No file paths on stdin" >&2; exit 1; }

SEMGREP_JSON=$(semgrep scan --config "$RULE_PATH" "${FILES[@]}" --json --quiet)

output=""
while IFS= read -r result; do
  path=$(echo "$result" | jq -r '.path')
  start_offset=$(echo "$result" | jq -r '.start.offset')
  end_offset=$(echo "$result" | jq -r '.end.offset')
  start_line=$(echo "$result" | jq -r '.start.line')
  start_col=$(echo "$result" | jq -r '.start.col')
  end_line=$(echo "$result" | jq -r '.end.line')
  end_col=$(echo "$result" | jq -r '.end.col')

  value=$(tail -c +$((start_offset + 1)) "$path" | head -c $((end_offset - start_offset)))

  one=$(jq -cn \
    --arg kind "$KIND" \
    --arg value "$value" \
    --argjson start_line "$start_line" \
    --argjson start_col "$start_col" \
    --argjson end_line "$end_line" \
    --argjson end_col "$end_col" \
    '{kind: $kind, value: $value, start: {line: $start_line, column: $start_col}, end: {line: $end_line, column: $end_col}}')
  output="${output}${one}"$'\n'
done < <(echo "$SEMGREP_JSON" | jq -c '.results[]? // empty')

if [[ -z "$output" ]]; then
  echo "[]"
else
  echo "$output" | jq -cs 'if . == null then [] else . end'
fi
```

Make executable: `chmod +x scripts/semgrep_to_jxscout.sh`

### 3. Add to project settings

```json
{
  "analyzer": {
    "custom_analyzers": {
      "postmessage_no_origin": {
        "enabled": true,
        "type": "script",
        "file_types": ["js", "reversed_source"],
        "script": "$JXSCOUT_PROJECT_DIR/scripts/semgrep_to_jxscout.sh --rule $JXSCOUT_PROJECT_DIR/semgrep/postmessage_no_origin.yaml --kind postmessage_no_origin"
      }
    }
  }
}
```

## Testing analyzers

**Always test every new or modified analyzer before retriggering project-wide.** Use `analyze` command on single file:

```bash
jxscout-pro-v2 -c analyze --file-type <js|html|reversed_source> <file_path>
```

Outputs matches that would be generated but does **not** store them in DB.

If no project file contains the pattern you're targeting, create small temp test file with known patterns that should match, run `analyze` against it, verify output, delete temp file. Ensures analyzer works before committing to potentially long retrigger across full project.

## Retriggering analysis

After adding/modifying analyzers, retrigger to regen matches across project:

```bash
jxscout-pro-v2 -c retrigger-events --subscriber analyzer [options]
```

Options:
- `--glob <pattern>` -- only retrigger for files matching glob (e.g. `*.js`, `/path/to/*.html`)
- `--event-name <name>` -- filter by event name (repeatable)
- `--status <status>` -- filter by status: `done`, `failed`, `killed` (repeatable)
- `--json` -- output result as JSON

**Always retrigger after adding/modifying an analyzer** -- without this, new matches won't exist in DB. Skip retriggering only if user explicitly says not to. On large projects mention it may take a while, but proceed unless told otherwise. Use `--glob` to scope retrigger to specific files/dirs for faster targeted run.

To see available subscribers + events:

```bash
jxscout-pro-v2 -c list-subscribers --json
```

## Updating the VS Code matches view

**Always add new match kinds to VS Code matches view.** Without this, analyzer's results won't be visible in sidebar and analyzer is effectively useless.

Add entry for match kind under `vscode_extension > matches_view > structure` in `settings.jsonc`. Since `extend_default_structure` defaults to `true`, custom entries auto-merged with built-in defaults — only add new entry, not copy entire structure.

Example entry to add to `structure` array:

```json
{
  "type": "navigation",
  "label": "Sensitive Fetches",
  "icon": "vscode:shield",
  "children": [
    {
      "type": "match",
      "match_kind": "sensitive_fetch",
      "icon": "vscode:shield",
      "dont_collapse_individual_matches": true
    }
  ]
}
```

- `type`: `"navigation"` for tree nodes, `"match"` for leaves showing actual matches
- `match_kind`: must match kind string from analyzer config
- `icon`: `jxscout:<name>` for built-in icons, `vscode:<name>` for VS Code icons, or `file:/path/to/icon.svg` for custom SVGs
- `dont_collapse_individual_matches`: controls if matches with same value collapsed into one tree node or shown individually (see below)

### Collapsing vs. showing individual matches

By default, matches with same value collapsed into single tree node (e.g. `/api/users` appearing in 5 files = one `/api/users` node). Useful for value-oriented match kinds where value itself matters -- paths, URLs, hostnames, query params, secrets.

For source/sink analyzers, collapsing is **wrong**. Two matches like `document.innerHTML = e` can have same textual value but represent completely different code locations with different variables, contexts, security implications. Set `"dont_collapse_individual_matches": true` so every match gets own node.

Rule of thumb:
- **Collapse** (default, or `false`): match value alone tells you everything -- paths, URLs, hostnames, secrets, query params
- **Don't collapse** (`true`): match value is code snippet where surrounding context matters -- sinks (`innerHTML`, `eval`), event handlers (`onmessage`), assignments, function calls

To fully replace default structure (e.g., remove built-in match kinds), set `extend_default_structure: false` under `vscode_extension > matches_view` and provide complete structure yourself.

jxscout auto-reloads when `settings.jsonc` changes, so view updates immediately after saving.

## Workflow for adding a custom analyzer

1. Decide analyzer type: regex for simple literal patterns, derived for filtering existing match kinds, script for code-semantic analysis (prefer semgrep for JS/TS when available)
2. Add config to `settings.jsonc` under `analyzer > custom_analyzers`
3. Test with `analyze` on file that should match (create temp test file if needed, then delete)
4. **Always** add new match kind to VS Code matches view in `settings.jsonc`
5. **Always** retrigger analysis with `retrigger-events --subscriber analyzer` (skip only if user explicitly says not to)
6. Query results with `get-matches --match-kind <your_kind> --json`
