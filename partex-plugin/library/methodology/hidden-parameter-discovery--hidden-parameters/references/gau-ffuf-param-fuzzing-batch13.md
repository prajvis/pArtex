# Hidden Parameter Discovery via waymore + FFUF

**Source:** medium.com/@calfcrusher — "Fuzzing Websites to Find Hidden Parameters"

## Methodology

### Step 1: Harvest URLs from Subdomains

```bash
cat subdomains.txt | while read sub; do waymore -i "$sub" -mode U -oU "${sub}_urls.txt"; done
cat *_urls.txt | grep -vE "\.(png|jpg|gif|jpeg|swf|woff|svg|pdf|tiff|tif|bmp|webp|ico|mp4|mov|js|css|eps|raw)$" | sort -u | tee all_urls.txt
```
`waymore` fetches from Wayback CDX, Common Crawl, OTX, URLScan, VirusTotal.

### Step 2: Deduplicate + Filter Live URLs

```bash
cat all_urls.txt | uro | httpx -mc 200 -silent | tee live_urls.txt
```
`uro` deduplicates similar URL patterns; `httpx` filters to live URLs.

### Step 3: Extract PHP Endpoints

```bash
cat live_urls.txt | grep ".php" | cut -f1 -d"?" | sed 's:/*$::' | sort -u > php_endpoints_urls.txt
```

### Step 4: Fuzz Hidden Params w/ FFUF

```bash
ffuf -w /path/to/params-wordlist.txt -u "TARGET_URL?FUZZ=test" -mc 200 -of csv -o results.csv
```
Use SecLists `Fuzzing/LFI/LFI-Jhaddix.txt` or `Discovery/Web-Content/burp-parameter-names.txt`. Filter by response size changes or status codes differing from baseline.

## Tips

- POST body: `-d "FUZZ=test" -H "Content-Type: application/x-www-form-urlencoded"`
- Intelligent discovery: `arjun -u URL -oJ output.json`
- Check JS files for hardcoded param names
- Historical Wayback params may still be active but undocumented
