# FFUF Command Cookbook

Comprehensive command reference. Patterns are starting points — reorder flags, change wordlists, and adjust rates per target.

## Core Concepts

### FUZZ Keyword

`FUZZ` is placeholder replaced from your wordlist. Place it anywhere:
- URLs: `https://target.com/FUZZ`
- Headers: `-H "Host: FUZZ"`
- POST data: `-d "username=admin&password=FUZZ"`
- Multiple positions with custom keywords: `-w wordlist.txt:CUSTOM` then use `CUSTOM` instead of `FUZZ`

### Multi-wordlist Modes

- **clusterbomb** (default): cartesian product of all wordlists
- **pitchfork**: parallel 1-to-1 iteration
- **sniper**: tests one position at time across multiple FUZZ positions

## Use Cases

### Directory and File Discovery

```bash
# Basic
ffuf -w wordlist.txt -u https://target.com/FUZZ -ac

# With extensions
ffuf -w wordlist.txt -u https://target.com/FUZZ -e .php,.html,.txt,.pdf -ac

# Recursive
ffuf -w wordlist.txt -u https://target.com/FUZZ -recursion -recursion-depth 2 -ac
```

### Subdomain / Virtual Host Discovery

```bash
# Subdomain via DNS
ffuf -w subdomains.txt -u https://FUZZ.target.com -ac

# Virtual host via Host header
ffuf -w subdomains.txt -u https://target.com -H "Host: FUZZ.target.com" -fs <baseline_size>
```

### Parameter Fuzzing

```bash
# GET parameter names
ffuf -w params.txt -u "https://target.com/script.php?FUZZ=test" -ac

# GET parameter values
ffuf -w values.txt -u "https://target.com/script.php?id=FUZZ" -fc 401

# Multiple parameters via clusterbomb
ffuf -w params.txt:PARAM -w values.txt:VAL -u "https://target.com/?PARAM=VAL" -mode clusterbomb
```

### POST Body Fuzzing

```bash
# Form-encoded
ffuf -w passwords.txt -X POST -d "username=admin&password=FUZZ" -u https://target.com/login -fc 401

# JSON
ffuf -w entries.txt -X POST -H "Content-Type: application/json" \
  -d '{"name":"FUZZ","key":"value"}' -u https://target.com/api -fr "error"

# Pitchfork (paired wordlists)
ffuf -w users.txt:USER -w passes.txt:PASS -X POST \
  -d "username=USER&password=PASS" -u https://target.com/login -mode pitchfork
```

### Header Fuzzing

```bash
ffuf -w wordlist.txt -u https://target.com -H "X-Custom-Header: FUZZ" -ac
```

## Filtering and Matching

### Matchers (include results)
- `-mc` status codes (default: 200-299,301,302,307,401,403,405,500)
- `-ml` line count
- `-mr` regex
- `-ms` response size
- `-mt` response time (`>100`, `<100` ms)
- `-mw` word count

### Filters (exclude results)
- `-fc` status codes (`-fc 404,403,401`)
- `-fl` line count
- `-fr` regex (`-fr "error"`)
- `-fs` response size (`-fs 42,4242`)
- `-ft` response time
- `-fw` word count

### Auto-Calibration

`-ac` automatically detects and filters repeating false-positive responses (random 404/403 patterns, dynamic content). It is single highest-value flag for cleaner output. Strongly recommended by default; omit it deliberately when you specifically need raw output.

```bash
ffuf -w wordlist.txt -u https://target.com/FUZZ -ac        # standard
ffuf -w wordlist.txt -u https://target.com/FUZZ -ach       # per-host (multi-host scans)
ffuf -w wordlist.txt -u https://target.com/FUZZ -acc "404NotFound"  # custom calibration string
```

## Rate, Timing, Stealth

```bash
# Rate-limit
ffuf -w wordlist.txt -u https://target.com/FUZZ -rate 2

# Random delay
ffuf -w wordlist.txt -u https://target.com/FUZZ -p 0.1-2.0

# Concurrency (default 40)
ffuf -w wordlist.txt -u https://target.com/FUZZ -t 10

# Time budget
ffuf -w wordlist.txt -u https://target.com/FUZZ -maxtime 60
ffuf -w wordlist.txt -u https://target.com/FUZZ -maxtime-job 60 -recursion
```

## Output

```bash
ffuf -w w.txt -u https://t/FUZZ -o results.json                    # default (json)
ffuf -w w.txt -u https://t/FUZZ -of html -o results.html           # html
ffuf -w w.txt -u https://t/FUZZ -of csv -o results.csv             # csv
ffuf -w w.txt -u https://t/FUZZ -of all -o results                 # all formats
ffuf -w w.txt -u https://t/FUZZ -s | tee results.txt               # silent + tee
```

## Proxy / Auth / Encoding

```bash
# HTTP proxy (Caido / Burp)
ffuf -w w.txt -u https://t/FUZZ -x http://127.0.0.1:8080

# SOCKS5
ffuf -w w.txt -u https://t/FUZZ -x socks5://127.0.0.1:1080

# Replay matched requests through proxy
ffuf -w w.txt -u https://t/FUZZ -replay-proxy http://127.0.0.1:8080

# Cookies
ffuf -w w.txt -u https://t/FUZZ -b "sessionid=abc; token=xyz"

# Client cert
ffuf -w w.txt -u https://t/FUZZ -cc client.crt -ck client.key

# Encoders
ffuf -w w.txt -u "https://t/?q=FUZZ" -enc 'FUZZ:urlencode'
ffuf -w w.txt -u "https://t/?q=FUZZ" -enc 'FUZZ:urlencode b64encode'
```

## Vulnerability Probing (one-shot scans)

```bash
# Reflective indicator-based SQLi
ffuf -w sqli_payloads.txt -u "https://t/page.php?id=FUZZ" -mr "SQL syntax|ORA-|mysql"

# XSS reflection check (use only for surface scan; confirm in browser)
ffuf -w xss_payloads.txt -u "https://t/search?q=FUZZ" -mr "<script>"

# Cmd-injection signal
ffuf -w cmdi_payloads.txt -u "https://t/exec?cmd=FUZZ" -fr "error"
```

## Batch Across Targets

```bash
cat targets.txt | xargs -I@ sh -c 'ffuf -w wordlist.txt -u @/FUZZ -ac'

for url in $(cat targets.txt); do
  ffuf -w wordlist.txt -u $url/FUZZ -ac \
    -o "results_$(echo $url | md5sum | cut -d' ' -f1).json"
done
```

## Configuration File

`~/.config/ffuf/ffufrc`:
```
[http]
headers = ["User-Agent: Mozilla/5.0"]
timeout = 10

[general]
colors = true
threads = 40

[matcher]
status = "200-299,301,302,307,401,403,405,500"
```

## Quick Reference Card

| Task | Pattern |
|------|---------|
| Directory | `ffuf -w wordlist.txt -u https://target.com/FUZZ -ac` |
| Subdomain | `ffuf -w subdomains.txt -u https://FUZZ.target.com -ac` |
| Param name | `ffuf -w params.txt -u "https://target.com/page?FUZZ=value" -ac` |
| POST body | `ffuf -w wordlist.txt -X POST -d "param=FUZZ" -u https://target.com/endpoint` |
| Add extensions | `-e .php,.html,.txt` |
| Filter status | `-fc 404,403` |
| Filter size | `-fs 1234` |
| Rate limit | `-rate 2` |
| Output | `-o results.json` |
| Verbose | `-c -v` |
| Recursion | `-recursion -recursion-depth 2` |
| Through proxy | `-x http://127.0.0.1:8080` |
