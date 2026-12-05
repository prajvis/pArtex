# FFUF Troubleshooting

| Symptom | Causes / Fixes |
|---|---|
| Too many false positives | Add `-ac` if missing. Filter by size with `-fs <baseline>`. Use `-fr` regex against typical error body. |
| Scan too slow | Increase threads (`-t 100`). Reduce wordlist. Use `-ignore-body` if response content is irrelevant. |
| Getting blocked / rate-limited | Lower `-rate 2`, add delay `-p 0.5-1.5`, fewer threads `-t 10`, rotate User-Agent / IP, use proxy chain. |
| Missing expected results | Check filter aggressiveness. Use `-mc all` to see every response. Disable `-ac` temporarily to confirm it's not false-positive-filtering real hits. Run with `-v` to inspect status / size distribution. |
| `Content-Length` mismatches when using `--request` | Re-capture request after editing — many proxies recompute Content-Length on send. |
| FUZZ keyword not replaced | Check it's UPPERCASE (case-sensitive). If using custom keywords, ensure they match `:KEY` in wordlist flag. |
| `connection refused` through proxy | Confirm proxy is listening (`ccurl recon HEAD https://example.com` returns non-zero `curl_exit` if proxy down). Caido and Burp use different default ports. |
| Recursion runs forever | Set `-recursion-depth 2` and `-maxtime-job 120` to bound it. |

## Result Analysis

Use `ffuf_helper.py analyze results.json` to surface anomalies (different sizes, status code clusters, unusual timing) instead of scanning every line manually. Endpoints worth flagging:
- `admin`, `api`, `backup`, `config`, `.git`, `.svn`, `.env`, `debug`, `console`
- Stack traces, version banners, default page titles
- Out-of-band response sizes (1 entry that is 5KB while rest are 200B)
