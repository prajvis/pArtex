# Stack Trace Detector

**ID:** `hunt-stack-trace-detector`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies stack traces and verbose error messages from 7 language runtimes leaked in HTTP responses: Java, Python, Node.js, PHP, Go, Ruby, and .NET. Stack traces expose internal file paths, class/function names, line numbers, dependency versions, and sometimes database queries or credentials. See `skills/sql-injection/`.

## Detection criteria

- Skips binary content types (images, audio, video, PDF, zip, fonts)
- **Java:** `at <package>.<Class>.` or `java.lang.` or `Caused by:`
- **Python:** `Traceback (most recent call last)` or `File "*.py", line N`
- **Node.js:** `at Object.<anonymous>` or `at Module.` or `node_modules/` in stack context
- **PHP:** `Fatal error:...in...on line` or `Warning:...in...on line` or `Stack trace:...#N`
- **Go:** `goroutine N` or `panic:` with `.go:N` or `.go:N` in stack context
- **Ruby:** `.rb:N:in` or `NoMethodError` with `.rb` in trace
- **.NET:** `at ...(...)  in ...:line N` or `Server Error in...Application` or `Stack Trace:...at System`
- First 300 characters captured as evidence

## Signal output

- **Title:** `DETECT: Java Stack Trace Exposed` / `DETECT: Python Stack Trace Exposed` / etc.
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-stack-trace:<host>:<path>:<lang-slug>`

## False positive rate

**Low** — Each language detection uses multiple specific patterns. Binary responses are excluded. The regex patterns target runtime-specific stack frame formats that rarely appear in normal application output.

## Next steps

Extract internal file paths, package names, and version numbers from the trace. Use disclosed internal structure for targeted path traversal or injection attacks. Check if the error reveals database query syntax for SQL injection refinement.

## Community workflow overlap

None.
