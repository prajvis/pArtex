/**
 * OpenHunt Detection: XSLT Processing Surface
 * ID: hunt-xslt-processing-surface
 * Category: Injection (Derived)
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/xslt-injection/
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
  const query = request.getQuery() ?? '';
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
  const reqBody = request.getBody()?.toText() ?? '';
  const respBody = response.getBody()?.toText() ?? '';
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const code = response.getCode();

  if (respContentType.includes('image/') || respContentType.includes('audio/') || respContentType.includes('video/')) return;

  const findings = [];

  // --- Detection A: XSLT vendor error strings in response body ---
  const vendorErrors = [
    { re: /org\.apache\.xalan/i, name: 'Apache Xalan (Java)' },
    { re: /Apache Software Foundation \(Xalan Java\)/i, name: 'Apache Xalan Java (vendor string)' },
    { re: /net\.sf\.saxon/i, name: 'Saxon (net.sf.saxon)' },
    { re: /Saxonica/i, name: 'Saxonica Saxon' },
    { re: /MSXML/i, name: 'MSXML (Microsoft)' },
    { re: /Sablotron/i, name: 'Sablotron (PHP)' },
    { re: /Transformiix/i, name: 'Transformiix (Mozilla)' },
    { re: /libxslt/i, name: 'libxslt' },
  ];

  for (const { re, name } of vendorErrors) {
    if (re.test(respBody)) {
      findings.push({
        type: 'vendor-error',
        title: 'DETECT: XSLT Processor Vendor String in Response (' + name + ')',
        detail: 'Response discloses XSLT processor vendor: ' + name + '\nXSLT processors are often injectable via stylesheet parameters or template injection\nTest with: <xsl:value-of select="system-property(\'xsl:vendor\')"/>\nEscalate with: <xsl:value-of select="php:function(\'system\',\'id\')"/> or document() SSRF',
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection A2: TransformerException / javax.xml.transform stack traces ---
  const transformerExceptions = [
    { re: /TransformerException/i, name: 'TransformerException' },
    { re: /TransformerConfigurationException/i, name: 'TransformerConfigurationException' },
    { re: /javax\.xml\.transform/i, name: 'javax.xml.transform' },
  ];

  for (const { re, name } of transformerExceptions) {
    if (re.test(respBody)) {
      findings.push({
        type: 'vendor-error',
        title: 'DETECT: XSLT Transformer Exception in Response (' + name + ')',
        detail: 'Response contains Java XSLT transformer exception: ' + name + '\nConfirms XSLT processing — test for injection via controlled stylesheet or template parameters',
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection A3: xsl:vendor / system-property values reflected ---
  const systemPropReflected = /xsl:vendor|xsl:version|xsl:vendor-url/i;
  if (systemPropReflected.test(respBody) && code === 200) {
    findings.push({
      type: 'vendor-error',
      title: 'DETECT: XSLT system-property() Value Reflected in Response',
      detail: 'Response contains reflected xsl:vendor, xsl:version, or xsl:vendor-url values\nIndicates XSLT template is processing user-controlled input and reflecting system-property() output\nThis confirms XSLT injection with read access to processor metadata',
      confidence: 'High',
    });
  }

  // --- Detection A4: "not valid XSLT" error string ---
  if (/not valid XSLT/i.test(respBody)) {
    findings.push({
      type: 'vendor-error',
      title: 'DETECT: XSLT Validation Error in Response',
      detail: '"not valid XSLT" error confirms active XSLT processing in this endpoint\nInject into stylesheet/template parameters with XSLT 1.0 payload',
      confidence: 'High',
    });
  }

  // --- Detection B: Request surface — XSLT-related parameters ---
  const fullUrl = path + '?' + query;

  // Solr XSLT response writer: wt=xslt
  const isSolrXslt = /[?&]wt=xslt/i.test('?' + query);
  // Solr tr= template selector
  const hasSolrTr = /[?&]tr=[^&]+/i.test('?' + query);
  // Generic stylesheet/transform parameters with path-like values
  const xsltParamRe = /[?&](stylesheet|xsl|xslt|transform|template)=[^&\s]{2,}/i;
  const hasXsltParam = xsltParamRe.test('?' + query) || xsltParamRe.test(reqBody);
  // File upload with .xsl or .xslt extension
  const isXslUpload = reqContentType.includes('multipart') && /filename="[^"]*\.xslt?"/i.test(reqBody);
  // Solr admin path
  const isSolrPath = /\/solr\//i.test(path);

  if (isSolrXslt) {
    findings.push({
      type: 'request-surface',
      title: 'DETECT: Solr XSLT Response Writer Parameter (wt=xslt)',
      detail: 'Request uses wt=xslt parameter — Solr XSLT response writer\nThis is the attack vector for CVE-2013-6397 (Solr XSLT injection RCE)\nTest: append &tr=payload.xsl pointing to attacker-controlled stylesheet\nAlso test with tr= pointing to local Solr XSLT templates for SSRF',
      confidence: 'High',
    });
  } else if (hasXsltParam) {
    const paramMatch = ('?' + query).match(xsltParamRe) || reqBody.match(xsltParamRe);
    const paramName = paramMatch ? paramMatch[1] : 'xslt-param';
    findings.push({
      type: 'request-surface',
      title: 'DETECT: XSLT Parameter in Request (' + paramName + '=)',
      detail: 'Request contains XSLT/stylesheet parameter: ' + paramName + '\nTest with attacker-controlled stylesheet URL to achieve SSRF\nEscalate to RCE via: <xsl:value-of select="php:function(\'exec\',\'id\')"/> or Java extension functions',
      confidence: 'Medium',
    });
  }

  if (isXslUpload) {
    findings.push({
      type: 'request-surface',
      title: 'DETECT: XSL/XSLT File Upload',
      detail: 'File upload endpoint accepting .xsl or .xslt file\nIf the server processes this stylesheet, inject XSLT payload for:\n- SSRF via <xsl:value-of select="document(\'http://169.254.169.254/latest/meta-data/\')">\n- RCE via processor extension functions\n- File read via document(\'/etc/passwd\')',
      confidence: 'High',
    });
  }

  // --- Detection C: Solr XSLT surface indicators in response ---
  const hasSolrResponseHeader = /"responseHeader"/.test(respBody) && /"QTime"/.test(respBody);
  const isSolrPort8983 = /:(8983)\//.test(request.getHost() + ':' + (request.getPort ? request.getPort() : ''));

  if (hasSolrResponseHeader && (isSolrPath || isSolrPort8983 || isSolrXslt || hasSolrTr)) {
    findings.push({
      type: 'solr-surface',
      title: 'DETECT: Solr XSLT Attack Surface',
      detail: 'Solr JSON response detected at a Solr-indicative path or port\nSolr XSLT response writer (wt=xslt) allows attacker to specify arbitrary XSL templates\nCVE-2013-6397: unauthenticated RCE via crafted XSLT stylesheet\nTest: GET /solr/<collection>/select?q=*&wt=xslt&tr=<attacker>.xsl\nAlso test: /solr/admin/cores, /solr/#/ for unauthenticated admin access',
      confidence: 'High',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = 'detect:hunt-xslt-processing-surface:' + host + ':' + path + ':' + slug;

    await sdk.findings.create({
      title: f.title,
      description: 'Host: ' + host + '\nPath: ' + path + '\nMethod: ' + method + '\nConfidence: ' + f.confidence + '\n' + f.detail + '\nSkill: ~/.claude/skills/xslt-injection/',
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
