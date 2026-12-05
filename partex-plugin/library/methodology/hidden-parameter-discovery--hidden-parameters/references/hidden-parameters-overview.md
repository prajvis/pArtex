# Hidden Parameters Overview

Web apps have undocumented parameters not exposed in UI. Discovering via fuzzing can reveal debugging interfaces, admin functionality, or injection-vulnerable params.

## Attack Surface

- URL query params
- POST body params
- HTTP headers
- JSON request bodies
- Cookie values

## Parameter Brute-Forcing

```bash
arjun -u https://example.com/
arjun -u https://example.com/ -m POST
arjun -u https://example.com/ -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt

# Passive param discovery from JS
xnLinkFinder -i https://example.com -op params.txt
arjun -u https://example.com/ -w params.txt
```

## Wordlists

| Wordlist | Source |
|----------|--------|
| [large.txt](https://github.com/s0md3v/Arjun/blob/master/arjun/db/large.txt) | Arjun |
| [medium.txt](https://github.com/s0md3v/Arjun/blob/master/arjun/db/medium.txt) | Arjun |
| [small.txt](https://github.com/s0md3v/Arjun/blob/master/arjun/db/small.txt) | Arjun |
| [sam-cc-parameters-lowercase-all.txt](https://github.com/the-xentropy/samlists/blob/main/sam-cc-parameters-lowercase-all.txt) | samlists |

## Historical Parameter Discovery

- Wayback Machine for old URL patterns
- Parse JS files for unused/hidden params
- `waymore -i target.com -mode U -oU urls.txt`

## Tools

| Tool | Description |
|------|-------------|
| [PortSwigger/param-miner](https://github.com/PortSwigger/param-miner) | Caido ParamFinder plugin |
| [s0md3v/Arjun](https://github.com/s0md3v/Arjun) | HTTP parameter discovery suite |
| [xnLinkFinder](https://github.com/xnl-h4ck3r/xnLinkFinder) | Passive param discovery from JS |
| [waymore](https://github.com/xnl-h4ck3r/waymore) | Fetch URLs from multiple archive sources |
| [ParamSpider](https://github.com/devanshbatham/ParamSpider) | Mine URLs from web archives |

## Remediation

- Remove debugging + admin params from production
- Proper authorization on all params
- Don't rely on parameter obscurity for security

## References

- [Hacker tools: Arjun - Intigriti - May 17, 2021](https://blog.intigriti.com/2021/05/17/hacker-tools-arjun-the-parameter-discovery-tool/)
- [Parameter Discovery: A quick guide - YesWeHack - April 20, 2022](http://web.archive.org/web/20220420123306/https://blog.yeswehack.com/yeswerhackers/parameter-discovery-quick-guide-to-start)
