/**
 * OpenHunt Detection: XPath Injection Indicators
 * ID: hunt-xpath-injection-indicators
 * Category: Injection (Derived)
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/xpath-injection/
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

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const host = request.getHost();
  const path = request.getPath();
  const method = request.getMethod();
  const respBody = response.getBody()?.toText() ?? '';
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const code = response.getCode();

  if (respContentType.includes('image/') || respContentType.includes('audio/') || respContentType.includes('video/')) return;

  const findings = [];

  // --- Detection A1: XPath exception class names ---
  const xpathExceptions = [
    { re: /XPathExpressionException/i, name: 'XPathExpressionException (Java)' },
    { re: /XPathException/i, name: 'XPathException' },
    { re: /javax\.xml\.xpath/i, name: 'javax.xml.xpath stack trace' },
    { re: /DOMXPath(?:->query)?/i, name: 'DOMXPath (PHP)' },
    { re: /SimpleXML/i, name: 'SimpleXML (PHP)' },
    { re: /Error parsing.*XPath/i, name: 'XPath parse error' },
  ];

  for (const { re, name } of xpathExceptions) {
    if (re.test(respBody)) {
      findings.push({
        type: 'error',
        title: 'DETECT: XPath Exception in Response (' + name + ')',
        detail: 'Response contains XPath exception class: ' + name + '\nThis confirms an XPath-based query is processing user input\nTest with: \' or \'1\'=\'1, \']), /*, boolean(1)',
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection A2: libxml2 and Xalan error strings ---
  const libErrors = [
    { re: /xmlParseError/i, name: 'libxml2 xmlParseError' },
    { re: /libxml2/i, name: 'libxml2' },
    { re: /Xalan/i, name: 'Xalan XSLT/XPath processor' },
  ];

  let foundLibError = false;
  for (const { re, name } of libErrors) {
    if (re.test(respBody)) {
      findings.push({
        type: 'error',
        title: 'DETECT: XPath Processor Error in Response (' + name + ')',
        detail: 'Response contains XML/XPath processor error string: ' + name + '\nConfirms XML processing in this endpoint — test for XPath injection',
        confidence: 'High',
      });
      foundLibError = true;
      break;
    }
  }

  // --- Detection A3: "invalid expression" near xpath/xml context ---
  if (!foundLibError && /invalid expression/i.test(respBody)) {
    const lowerBody = respBody.toLowerCase();
    const idx = lowerBody.indexOf('invalid expression');
    const window = lowerBody.substring(Math.max(0, idx - 200), idx + 200);
    if (/xpath|xquery|xml|xsl/.test(window)) {
      findings.push({
        type: 'error',
        title: 'DETECT: XPath Invalid Expression Error',
        detail: '"invalid expression" found adjacent to xpath/xml context in response\nLikely indicates an XPath query error triggered by input',
        confidence: 'Medium',
      });
    }
  }

  // --- Detection A4: XPath query fragment disclosed in error ---
  const xpathQueryFragments = [
    { re: /\/\/\w+\[[\w\/]+\/text\(\)\s*=/, name: 'XPath predicate with text() axis' },
    { re: /\/\/\w+\[@\w+\s*=/, name: 'XPath attribute predicate' },
    { re: /\bselect\s*=\s*['"]\/\//, name: 'XPath select="// attribute' },
    { re: /\bxpath\s*=\s*['"][^'"]{5,}['"]/, name: 'xpath= parameter in response' },
    { re: /count\(\/\/\w+\)/, name: 'XPath count() expression' },
    { re: /string\(\/\/\w+\)/, name: 'XPath string() expression' },
  ];

  for (const { re, name } of xpathQueryFragments) {
    if (re.test(respBody)) {
      findings.push({
        type: 'disclosure',
        title: 'DETECT: XPath Query Fragment Disclosed (' + name + ')',
        detail: 'An XPath expression fragment is visible in the response body: ' + name + '\nPartial query disclosure enables targeted injection — craft payload to match the disclosed structure\nTest blind XPath injection: \' or \'1\'=\'1 / \' and count(//user)>0 and \'1\'=\'1',
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection B: SOAP endpoints with XPath error indicators ---
  const isSoap = (
    respContentType.includes('text/xml') ||
    respContentType.includes('application/soap') ||
    /soap:Envelope|soap:Body|soap:Fault/i.test(respBody)
  );

  if (isSoap && findings.length > 0) {
    findings.push({
      type: 'surface',
      title: 'DETECT: SOAP Endpoint with XPath Error',
      detail: 'XPath error detected on a SOAP endpoint\nSOAP services frequently use XPath to process XML payloads\nInject into all XML element values and SOAP headers',
      confidence: 'High',
    });
  }

  // --- Detection B2: Network appliance / auth login paths ---
  const isAuthPath = /\/(login|auth|signin|authenticate|session|vpn|admin\/login|webvpn)\b/i.test(path);
  const hasXpathSignal = findings.some(f => f.type === 'error' || f.type === 'disclosure');

  if (isAuthPath && hasXpathSignal) {
    findings.push({
      type: 'surface',
      title: 'DETECT: XPath Injection on Auth/Login Endpoint',
      detail: 'XPath error or query disclosure on an authentication endpoint\nAuth bypass via XPath injection is common on:\n- Network appliances (Citrix, Cisco, Fortinet)\n- Custom XML-backed login forms\nTest: username=\' or 1=1 or \'a\'=\'a&password=x',
      confidence: 'High',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = 'detect:hunt-xpath-injection-indicators:' + host + ':' + path + ':' + slug;

    await sdk.findings.create({
      title: f.title,
      description: 'Host: ' + host + '\nPath: ' + path + '\nMethod: ' + method + '\nConfidence: ' + f.confidence + '\n' + f.detail + '\nSkill: ~/.claude/skills/xpath-injection/',
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
