/**
 * OpenHunt Detection: SSI / ESI Indicators
 * ID: hunt-ssi-esi-indicators
 * Category: Injection
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/server-side-include-injection/
 * Community overlap: none
 */
/**
 * Case-insensitive header lookup helper.
 * Caido SDK getHeaders() returns original-case keys (e.g. Content-Type, X-Powered-By).
 * This helper normalises them to lowercase for consistent access.
 */
function lowerHeaders(hdrs) {
  const out = {};
  const keys = Object.keys(hdrs);
  for (let i = 0; i < keys.length; i++) {
    out[keys[i].toLowerCase()] = hdrs[keys[i]];
  }
  return out;
}

export async function run({ request, response }, sdk) {
  if (!response) return;

  const host = request.getHost();
  const path = request.getPath();
  const method = request.getMethod();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip binary content types
  if (
    respContentType.includes('image/') ||
    respContentType.includes('audio/') ||
    respContentType.includes('video/') ||
    respContentType.includes('font/')
  ) return;

  const findings = [];

  // --- Detection A: SSI directive patterns in response body ---
  const ssiPatterns = [
    { re: /<!--#include\b/i, name: '<!--#include (SSI include directive)', severity: 'High', detail: 'SSI include directive found in response — confirms Server-Side Includes are active\nTest for SSRF and file read via: <!--#include virtual="/etc/passwd"-->' },
    { re: /<!--#exec\b/i, name: '<!--#exec (SSI exec directive)', severity: 'High', detail: 'SSI exec directive found in response — CRITICAL: confirms RCE-class SSI is active\nTest for command execution via: <!--#exec cmd="id"-->' },
    { re: /<!--#echo\b/i, name: '<!--#echo (SSI echo directive)', severity: 'High', detail: 'SSI echo directive found in response — confirms variable disclosure\nTest: <!--#echo var="DOCUMENT_NAME"--> <!--#echo var="DATE_LOCAL"-->' },
    { re: /<!--#printenv\b/i, name: '<!--#printenv (SSI environment dump)', severity: 'High', detail: 'SSI printenv directive found — dumps all server environment variables including secrets\nThis is a direct information disclosure vulnerability' },
    { re: /<!--#set\b/i, name: '<!--#set (SSI variable assignment)', severity: 'Medium', detail: 'SSI set directive found — SSI templating is active and accepting input\nMay allow variable manipulation leading to injection' },
    { re: /<!--#config\b/i, name: '<!--#config (SSI configuration directive)', severity: 'Medium', detail: 'SSI config directive found — SSI is active and configuration can be influenced' },
    { re: /\[an error occurred while processing this directive\]/i, name: 'SSI error (directive failed — SSI active)', severity: 'High', detail: 'Classic SSI error message — confirms SSI processing is enabled on server\nSSI is active but directive failed; inject directives into user-controlled fields' },
  ];

  for (const { re, name, severity, detail } of ssiPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: SSI Directive in Response (${name})`,
        detail,
        confidence: severity,
        slug: 'SSIDirective' + name.replace(/[^a-zA-Z0-9]/g, '').substring(0, 20),
      });
    }
  }

  // --- Detection B: ESI directive patterns in response body ---
  const esiBodyPatterns = [
    { re: /<esi:include\b/i, name: '<esi:include (SSRF/data exfiltration)', severity: 'High', detail: 'ESI include directive in response — confirms ESI processing\nTest for SSRF via: <esi:include src="http://internal-host/secret"/>\nExfiltrate cloud metadata: <esi:include src="http://169.254.169.254/latest/meta-data/"/>' },
    { re: /<esi:vars\b/i, name: '<esi:vars (ESI variable expansion)', severity: 'High', detail: 'ESI vars directive in response — variable expansion active\nTest for header injection via ESI variable references' },
    { re: /<esi:assign\b/i, name: '<esi:assign (ESI assignment)', severity: 'Medium', detail: 'ESI assign directive found — ESI templating engine active and accepting assignments' },
    { re: /<esi:try\b/i, name: '<esi:try (ESI try block)', severity: 'Medium', detail: 'ESI try/catch directive found — ESI error-handling templates active' },
    { re: /<esi:choose\b/i, name: '<esi:choose (ESI conditional)', severity: 'Medium', detail: 'ESI conditional logic found — ESI template execution confirmed' },
    { re: /<esi:when\b/i, name: '<esi:when (ESI when clause)', severity: 'Medium', detail: 'ESI when clause found — ESI conditional logic active' },
    { re: /<esi:debug\b/i, name: '<esi:debug (ESI debug output)', severity: 'High', detail: 'ESI debug directive — may expose internal ESI context, variables, and secrets\nDirect information disclosure in ESI-enabled proxy layer' },
    { re: /<!--esi\b/i, name: '<!--esi (ESI comment syntax)', severity: 'Medium', detail: 'ESI comment syntax found in response — ESI is active in the proxy/cache layer\nTest for blind ESI injection via comment-wrapped payloads' },
  ];

  for (const { re, name, severity, detail } of esiBodyPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: ESI Directive in Response (${name})`,
        detail,
        confidence: severity,
        slug: 'ESIDirective' + name.replace(/[^a-zA-Z0-9]/g, '').substring(0, 20),
      });
    }
  }

  // --- Detection C: ESI capability indicators in response headers ---
  const surrogateControl = (respHeaders['surrogate-control']?.[0] ?? '').toUpperCase();
  const surrogateCapability = (respHeaders['surrogate-capability']?.[0] ?? '');
  const xEsi = respHeaders['x-esi']?.[0] ?? '';

  if (surrogateControl.includes('ESI') || surrogateControl.includes('ESI/1.0')) {
    findings.push({
      title: 'DETECT: ESI Capability Advertised (Surrogate-Control: ESI)',
      detail: `Surrogate-Control header explicitly enables ESI: ${respHeaders['surrogate-control']?.[0]}\nThe origin server is instructing the CDN/proxy to process ESI directives\nTest for ESI injection in all user-controlled reflected content`,
      confidence: 'High',
      slug: 'ESICapabilitySurrogateControl',
    });
  }

  if (surrogateCapability) {
    findings.push({
      title: 'DETECT: ESI Capability Header Present (Surrogate-Capability)',
      detail: `Surrogate-Capability header present: ${surrogateCapability}\nIndicates a caching proxy advertising ESI capability to the origin server\nESI injection may be possible if the proxy processes responses`,
      confidence: 'Medium',
      slug: 'ESICapabilitySurrogateCapability',
    });
  }

  if (xEsi) {
    findings.push({
      title: 'DETECT: ESI Marker Header (X-ESI)',
      detail: `X-ESI header present: ${xEsi}\nNon-standard header indicating ESI processing layer\nTest for ESI injection across all endpoints`,
      confidence: 'Medium',
      slug: 'ESIMarkerHeader',
    });
  }

  // --- Detection D: SSI file extensions in request path ---
  if (/\.s(html|tm|htm)(\?|$)/i.test(path)) {
    const ext = path.match(/\.(s(?:html|tm|htm))/i)?.[1] ?? 'shtml';
    findings.push({
      title: `DETECT: SSI File Extension in Path (.${ext})`,
      detail: `.${ext} extension indicates Apache mod_include / IIS SSI file\nThe server parses SSI directives in this file type\nInject SSI directives via any user-controlled content rendered in this template`,
      confidence: code === 200 ? 'High' : 'Medium',
      slug: 'SSIFileExtension' + ext,
    });
  }

  // --- Detection E: Caching infrastructure indicators (ESI prerequisite — lower confidence) ---
  const xVarnish = respHeaders['x-varnish']?.[0] ?? '';
  const via = (respHeaders['via']?.[0] ?? '').toLowerCase();
  const xCache = respHeaders['x-cache']?.[0] ?? '';
  const xServedBy = respHeaders['x-served-by']?.[0] ?? '';
  const age = respHeaders['age']?.[0] ?? '';

  const cachingSignals = [];
  if (xVarnish) cachingSignals.push(`X-Varnish: ${xVarnish}`);
  if (via.includes('varnish')) cachingSignals.push(`Via: ${respHeaders['via']?.[0]}`);
  if (xServedBy) cachingSignals.push(`X-Served-By: ${xServedBy}`);

  if (cachingSignals.length > 0) {
    findings.push({
      title: 'DETECT: Varnish / ESI-Capable Caching Layer',
      detail: `Varnish or ESI-capable caching infrastructure detected:\n${cachingSignals.join('\n')}\nVarnish supports ESI/1.0 processing — test for ESI injection at all reflected input points\nESI is only exploitable if origin instructs proxy to process it (check Surrogate-Control)`,
      confidence: 'Low',
      slug: 'ESICachingLayerVarnish',
    });
  } else if ((xCache && /miss|hit|expired/i.test(xCache)) || age) {
    findings.push({
      title: 'DETECT: CDN / Reverse Proxy Caching Layer',
      detail: `Caching infrastructure detected (potential ESI prerequisite):\n${xCache ? 'X-Cache: ' + xCache : ''}${age ? '\nAge: ' + age : ''}\nCDN/reverse proxy present — probe for ESI support by injecting: <esi:include src="http://burpcollaborator.net/"/>\nAlso test for web cache poisoning attack surface`,
      confidence: 'Low',
      slug: 'ESICachingLayerCDN',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-ssi-esi-indicators:${host}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n\n${f.detail}\n\nSkill: ~/.claude/skills/server-side-include-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
