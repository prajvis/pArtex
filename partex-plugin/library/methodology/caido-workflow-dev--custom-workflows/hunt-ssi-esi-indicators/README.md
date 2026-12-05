# SSI / ESI Indicators

**ID:** `hunt-ssi-esi-indicators`
**Category:** Injection
**Kind:** Passive
**Colour:** `#f97316`

## What it detects

Identifies Server-Side Include (SSI) and Edge Side Include (ESI) attack surfaces across five detection layers. Detects SSI directives appearing in response bodies (`<!--#include`, `<!--#exec`, `<!--#echo`, `<!--#printenv`, `<!--#set`, `<!--#config`), the classic SSI processing error `[an error occurred while processing this directive]`, ESI directive tags in response bodies (`<esi:include`, `<esi:vars`, `<esi:assign`, `<esi:try`, `<esi:choose`, `<esi:when`, `<esi:debug`, `<!--esi`), ESI capability headers (`Surrogate-Control: ESI`, `Surrogate-Capability`, `X-ESI`), SSI file extensions in the request path (`.shtml`, `.stm`, `.shtm`), and caching infrastructure that is a prerequisite for ESI attacks (Varnish headers, `Via: 1.1 varnish`, `X-Served-By`, CDN cache indicators). References `skills/server-side-include-injection/`.

## Detection criteria

**A — SSI directives in response body:**
- `<!--#include` — SSI include directive (file read / SSRF)
- `<!--#exec` — SSI exec directive (RCE-class)
- `<!--#echo` — SSI echo (variable disclosure)
- `<!--#printenv` — SSI environment dump
- `<!--#set` / `<!--#config` — SSI templating active
- `[an error occurred while processing this directive]` — SSI active but directive failed

**B — ESI directives in response body:**
- `<esi:include` — SSRF / data exfiltration vector
- `<esi:vars` — ESI variable expansion
- `<esi:assign` / `<esi:try` / `<esi:choose` / `<esi:when` — ESI logic active
- `<esi:debug` — ESI debug output (info disclosure)
- `<!--esi` — ESI comment syntax

**C — ESI capability response headers:**
- `Surrogate-Control` containing `ESI` — origin explicitly enables ESI processing
- `Surrogate-Capability` — proxy advertising ESI support
- `X-ESI` — non-standard ESI marker

**D — SSI file extension in request path:**
- `.shtml` (Apache mod_include), `.stm` / `.shtm` (IIS SSI)

**E — Caching infrastructure (low-confidence ESI prerequisite):**
- `X-Varnish` header present
- `Via: 1.1 varnish` in response
- `X-Served-By` (Fastly)
- `X-Cache` with CDN hit/miss indicators or `Age` header

## Signal output

- **Title:** `DETECT: SSI Directive in Response (<directive>)`, `DETECT: ESI Directive in Response (<directive>)`, `DETECT: ESI Capability Advertised (Surrogate-Control: ESI)`, `DETECT: ESI Capability Header Present (Surrogate-Capability)`, `DETECT: ESI Marker Header (X-ESI)`, `DETECT: SSI File Extension in Path (.<ext>)`, `DETECT: Varnish / ESI-Capable Caching Layer`, `DETECT: CDN / Reverse Proxy Caching Layer`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-ssi-esi-indicators:<host>:<path>:<signal-slug>`

## False positive rate

**Low** for SSI/ESI directive detection — these strings do not appear in normal responses. **Low** for SSI file extensions — `.shtml`/`.stm` are unambiguous SSI indicators. **Medium** for ESI header detection — `Surrogate-Control` is definitive but `Surrogate-Capability` may appear without ESI being exploitable. **High** for caching infrastructure findings — these are informational surface indicators only; most CDN-fronted apps are not vulnerable to ESI injection.

## Next steps

- For `<!--#exec`: test `<!--#exec cmd="id"-->` injection in all user-controlled reflected fields (name, address, search terms)
- For `<!--#include`: test `<!--#include virtual="/etc/passwd"-->` for file read
- For `<esi:include`: test `<esi:include src="http://burpcollaborator.net/"/>` for blind SSRF, then pivot to cloud metadata
- For `.shtml` paths: fuzz all parameters with SSI payloads — the file is processed server-side by definition
- For `Surrogate-Control: ESI`: inject ESI tags in any parameter reflected through the caching layer
- For Varnish detection: verify ESI is enabled before escalating (check `Surrogate-Control` in origin response)

## Community workflow overlap

None — no community passive workflows cover SSI or ESI injection detection.
