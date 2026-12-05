# TLS Fingerprint Evasion (JA3 / JA4 / JA4+)

## Overview

Modern WAFs/bot-management fingerprint TLS handshake, not User-Agent. JA3/JA4 hash cipher suite list, extension order, supported groups, signature algorithms, ALPN from Client Hello. `curl --user-agent "Chrome/123"` hashes to curl's JA3 → blocked. Must send handshake matching claimed UA.

Cloudflare, Akamai Bot Manager, F5 Shape, DataDome, PerimeterX, Imperva Advanced Bot Protection all fingerprint TLS.

## Toolset

| Tool | Use |
|------|-----|
| `curl-impersonate` | Patched curl + BoringSSL mimicking specific Chrome/FF/Safari/Edge versions |
| `noble-tls` (Python) | `tls_client` successor; library of browser profiles |
| `hrequests` / `primp` (Python) | Drop-in `requests` replacement wrapping `curl-impersonate`/`utls` |
| `ja4py` | JA4 generation/validation; verify spoof matches |
| `utls` (Go) | Underlying building block for most tools above |

## Detecting TLS-Based Blocks

Symptoms:
- Same request via Chrome succeeds; via curl/Python → 403 / CAPTCHA / silent block.
- Cloudflare `1020`, Akamai refs starting `18.`, DataDome challenge with `dd_cookie`.
- WAF-blocked requests return fast (edge response); accepted requests have origin latency.

Confirmation:
```bash
# Fails (curl default JA3):
curl -A "Mozilla/5.0 ... Chrome/123.0.0.0 Safari/537.36" https://target.example.com/

# Succeeds (real Chrome JA3):
curl_chrome120 https://target.example.com/
```

## Variant 1: curl-impersonate

Binaries: `curl_chrome116`, `curl_chrome120`, `curl_chrome123`, `curl_chrome131`, `curl_ff117`, `curl_safari17_2_ios`, etc.

```bash
wget https://github.com/lwthiker/curl-impersonate/releases/download/v0.6.1/curl-impersonate-v0.6.1.x86_64-linux-gnu.tar.gz
tar xzf curl-impersonate-*.tar.gz
sudo mv curl-impersonate-v* /opt/curl-impersonate
export PATH=/opt/curl-impersonate:$PATH
```

Through Caido:
```bash
curl_chrome131 \
  -x http://127.0.0.1:8080 \
  --proxy-insecure -k \
  https://target.example.com/api/endpoint
```

**Note:** Caido terminates TLS then re-establishes with its own stack — impersonated handshake reaches Caido, not target. Confirm bypass works direct first; add Caido once WAF is past.

## Variant 2: noble-tls (Python)

```python
import noble_tls

session = noble_tls.Session(client="chrome_131")
session.proxies = {"http":"http://127.0.0.1:8080", "https":"http://127.0.0.1:8080"}
session.verify = False

resp = session.get(
    "https://target.example.com/api/endpoint",
    headers={
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    }
)
```

UA and TLS profile version must match. Mismatch (UA Chrome 131 + TLS Chrome 100) is itself fingerprint-able.

## Variant 3: hrequests / primp (Drop-in)

```python
import hrequests

session = hrequests.Session(browser='chrome', version=131)
session.proxies = {"https":"http://127.0.0.1:8080"}
session.verify = False
resp = session.get("https://target.example.com/")
```

## JA4 vs JA3 (2024–2026)

JA4+ adds: ALPN preferences (order matters), signature algorithms by hash, TLS version, HTTP/2 SETTINGS frame ordering, HPACK behavior.

Modern bot managers (Cloudflare 2024+, Akamai 2024+) use JA4+. JA3 match may still fail JA4+ if HTTP/2 layer is wrong.

Verify:
```bash
curl_chrome131 https://tls.peet.ws/api/all | jq .ja4
# Expected: t13d1517h2_8daaf6152771_b1ff8ab2d16f
```

Vanilla curl `--http2` uses curl SETTINGS — not browser-matching.

## When Bypass Still Fails

- **Behavioral fingerprinting** — DataDome, Akamai BP, PerimeterX check mouse/touch. See `headless-stealth-honeypot-avoidance.md`.
- **JS challenge tokens** — Turnstile, hCaptcha. See `captcha-cloudflare-turnstile-bypass.md`.
- **IP reputation** — datacenter IPs scored adversely; use residential proxy if program permits.

## Caido Workarounds

1. Bypass Caido for fingerprint-blocked endpoints → manually replay working request.
2. Caido "Pass-through" / TCP-level mode when available.
3. Build request in Caido → copy as `curl_chrome131` invocation → drop proxy flag → run direct.

## Key Takeaways

- TLS fingerprinting blocks UA-mismatched clients before application-layer rules fire. Detect by symptom: same request, different library, different result.
- `curl-impersonate` most reliable; `noble-tls` for Python; `hrequests` for drop-in replacement.
- JA4/JA4+ supersedes JA3 in modern bot managers — verify against `tls.peet.ws`.
- Caido terminates and re-establishes TLS — when bypass relies on wire-level handshake, replay direct without proxy.
- TLS fingerprint match necessary but not sufficient — behavioral fingerprinting layered on top.
