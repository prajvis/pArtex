/**
 * OpenHunt Detection: SAML Response Analyzer
 * ID: hunt-saml-response-analyzer
 * Category: Authentication
 * Colour: #a855f7
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/oauth-misconfiguration/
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
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());
  const reqBody = request.getBody()?.toText() ?? '';
  const respBody = response.getBody()?.toText() ?? '';
  const query = request.getQuery() ?? '';
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Body size guard
  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // --- Detection 1: SAML endpoint paths ---
  const samlPathRe = /\/(saml|saml2|SAML|SAML2)\/(login|acs|sso|sls|logout|metadata|idp|sp|SSOService|SingleSignOnService|AssertionConsumerService)/i;
  const samlAltPathRe = /\/(adfs\/ls|simplesaml|auth\/saml|sso\/saml|saml\/callback|saml\/consume)/i;
  if (samlPathRe.test(path) || samlAltPathRe.test(path)) {
    findings.push({
      slug: 'saml-endpoint',
      title: 'DETECT: SAML Endpoint',
      detail: `SAML endpoint detected: ${path}\nStatus: ${code}\nMethod: ${method}\nTest for: signature wrapping, assertion manipulation, XML injection`,
    });
  }

  // --- Detection 2: SAMLRequest/SAMLResponse in POST body or URL params ---
  const hasSamlInBody = /SAMLResponse=|SAMLRequest=/i.test(reqBody);
  const hasSamlInQuery = /SAMLResponse=|SAMLRequest=/i.test(query);
  if (hasSamlInBody || hasSamlInQuery) {
    let samlData = '';
    let location = hasSamlInBody ? 'POST body' : 'URL parameter';

    // Try to extract and decode the SAML payload for analysis
    const samlMatch = (hasSamlInBody ? reqBody : query).match(/SAMLResponse=([^&]+)/i);
    if (samlMatch) {
      try {
        samlData = atob(decodeURIComponent(samlMatch[1]));
      } catch (e) {
        samlData = '';
      }
    }

    findings.push({
      slug: 'saml-response',
      title: 'DETECT: SAMLResponse in Request',
      detail: `SAMLResponse detected in ${location}\nPath: ${path}\nSAML assertions present — test for signature bypass, assertion replay, and XML injection`,
    });

    // Sub-analysis of decoded SAML XML
    if (samlData.length > 0) {
      // Check for missing signature
      if (!/<(ds:|saml:|saml2:)?Signature[\s>]/i.test(samlData)) {
        findings.push({
          slug: 'unsigned-assertion',
          title: 'DETECT: Unsigned SAML Assertion',
          detail: `SAML response lacks XML signature element\nPath: ${path}\nHigh severity: unsigned assertions may be freely modified — test assertion forgery`,
        });
      }

      // Check for multiple assertion blocks
      const assertionCount = (samlData.match(/<(saml|saml2):Assertion[\s>]/gi) || []).length;
      if (assertionCount > 1) {
        findings.push({
          slug: 'multi-assertion',
          title: 'DETECT: Multiple SAML Assertions',
          detail: `${assertionCount} assertion blocks in SAML response\nPath: ${path}\nTest signature wrapping: one signed + one forged assertion`,
        });
      }

      // Check for XML comment in NameID
      if (/NameID[^>]*>.*<!--/i.test(samlData)) {
        findings.push({
          slug: 'nameid-comment',
          title: 'DETECT: XML Comment in SAML NameID',
          detail: `XML comment found inside NameID element\nPath: ${path}\nTest for comment truncation — parser may ignore text after comment boundary`,
        });
      }

      // Check for XSLT transform
      if (/Transform.*Algorithm.*XSLT/i.test(samlData) || /xsl:stylesheet/i.test(samlData)) {
        findings.push({
          slug: 'xslt-injection',
          title: 'DETECT: XSLT in SAML Response',
          detail: `XSLT transform detected in SAML XML\nPath: ${path}\nTest for XSLT injection leading to SSRF or RCE`,
        });
      }

      // Check for NotBefore/NotOnOrAfter timing attributes
      const notBeforeMatch = samlData.match(/NotBefore="([^"]+)"/i);
      const notOnOrAfterMatch = samlData.match(/NotOnOrAfter="([^"]+)"/i);
      if (notBeforeMatch || notOnOrAfterMatch) {
        findings.push({
          slug: 'saml-timing',
          title: 'DETECT: SAML Assertion Timing Attributes',
          detail: `Timing constraints found: ${notBeforeMatch ? 'NotBefore=' + notBeforeMatch[1] : ''} ${notOnOrAfterMatch ? 'NotOnOrAfter=' + notOnOrAfterMatch[1] : ''}\nPath: ${path}\nTest for: assertion replay outside validity window, clock skew tolerance`,
        });
      }

      // Check NameID format
      const nameIdMatch = samlData.match(/NameID[^>]*Format="([^"]+)"/i);
      if (nameIdMatch) {
        findings.push({
          slug: 'nameid-format',
          title: 'DETECT: SAML NameID Format',
          detail: `NameID Format: ${nameIdMatch[1]}\nPath: ${path}\nTest for: NameID manipulation, format mismatch between IdP and SP`,
        });
      }
    }
  }

  // --- Detection 3: SAML metadata endpoint ---
  if (/\/(saml|saml2)\/(metadata|sp|idp)/i.test(path) && code >= 200 && code < 300) {
    if (respBody.includes('EntityDescriptor') || respBody.includes('SPSSODescriptor') || respBody.includes('IDPSSODescriptor')) {
      findings.push({
        slug: 'saml-metadata',
        title: 'DETECT: SAML Metadata Exposed',
        detail: `SAML metadata accessible: ${path}\nEntityDescriptor found in response\nReview for: WantAssertionsSigned setting, consumer service URLs, signing certificates`,
      });

      // Check WantAssertionsSigned=false
      if (/WantAssertionsSigned\s*=\s*["']?false/i.test(respBody)) {
        findings.push({
          slug: 'want-assertions-unsigned',
          title: 'DETECT: WantAssertionsSigned=false in Metadata',
          detail: `SAML metadata indicates unsigned assertions accepted\nPath: ${path}\nHigh severity: SP does not require signed assertions — test assertion forgery`,
        });
      }
    }
  }

  // --- Detection 4: SAML error messages revealing parser info ---
  if (code >= 400 || (code >= 200 && code < 300 && respBody.length < 10000)) {
    const parserPatterns = [
      { re: /Santuario|xmlsec|org\.apache\.xml\.security/i, name: 'Java Santuario', cve: 'CVE-2013-4152' },
      { re: /pysaml2|saml2\.response/i, name: 'pysaml2', cve: 'CVE-2021-21239' },
      { re: /xmlsec1|xmlSecDSigCtx/i, name: 'xmlsec1', cve: 'CVE-2017-1000061' },
      { re: /OneLogin|ruby-saml/i, name: 'ruby-saml', cve: 'CVE-2024-45409' },
      { re: /SimpleSAMLphp|simplesaml/i, name: 'SimpleSAMLphp', cve: 'Multiple CVEs' },
      { re: /Shibboleth/i, name: 'Shibboleth', cve: '' },
    ];

    for (const { re, name, cve } of parserPatterns) {
      if (re.test(respBody)) {
        findings.push({
          slug: `parser-${name.toLowerCase().replace(/[^a-z0-9]/g, '')}`,
          title: `DETECT: SAML Parser Disclosed (${name})`,
          detail: `SAML implementation identified: ${name}${cve ? ' (' + cve + ')' : ''}\nPath: ${path}\nCheck for known vulnerabilities in this SAML library`,
        });
        break;
      }
    }

    // Check for XML dump in error response
    if (/<saml[2]?:(Assertion|Response|Issuer)/i.test(respBody) && code >= 400) {
      findings.push({
        slug: 'xml-dump-error',
        title: 'DETECT: SAML XML Leaked in Error Response',
        detail: `Error response contains SAML XML fragments\nPath: ${path}\nStatus: ${code}\nLeaked XML may reveal assertion structure, signing methods, and attribute names`,
      });
    }
  }

  // --- Detection 5: ADFS / Keycloak / Okta SAML endpoints ---
  if (/\/adfs\/(ls|services|oauth2)/i.test(path)) {
    findings.push({
      slug: 'adfs',
      title: 'DETECT: ADFS SAML Endpoint',
      detail: `Microsoft ADFS endpoint detected: ${path}\nTest for: token signing certificate extraction, relay state manipulation, SAML token bypass`,
    });
  }

  if (/\/auth\/realms\/[^/]+\/protocol\/saml/i.test(path)) {
    findings.push({
      slug: 'keycloak-saml',
      title: 'DETECT: Keycloak SAML Endpoint',
      detail: `Keycloak SAML endpoint detected: ${path}\nTest for: realm enumeration, SAML assertion manipulation, admin console access`,
    });
  }

  if (/\.okta\.com.*\/sso\/saml/i.test(`${host}${path}`)) {
    findings.push({
      slug: 'okta-saml',
      title: 'DETECT: Okta SAML Endpoint',
      detail: `Okta SAML SSO endpoint detected: ${path}\nTest for: SAML response manipulation, session fixation, IdP-initiated flow abuse`,
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-saml-response-analyzer:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\n${f.detail}\nNext step: Intercept SAML flow, decode assertions, test signature validation and assertion manipulation\nSkill: ~/.claude/skills/oauth-misconfiguration/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
