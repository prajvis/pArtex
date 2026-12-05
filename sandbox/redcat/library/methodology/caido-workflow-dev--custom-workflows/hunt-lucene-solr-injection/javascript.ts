/**
 * OpenHunt Detection: Lucene / Solr Injection Surface
 * ID: hunt-lucene-solr-injection
 * Category: Injection (Derived)
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/lucene-injection/
 * Community overlap: gap-sus-params (flags q/query/search param names under SQLI — no Solr-specific error or response pattern detection)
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
  const reqBody = request.getBody()?.toText() ?? '';
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if (respContentType.includes('image/') || respContentType.includes('audio/') || respContentType.includes('video/')) return;

  const findings = [];

  // --- Detection A: Lucene / Solr error patterns in response body ---
  const solrErrorPatterns = [
    { re: /SolrException/i, name: 'SolrException' },
    { re: /org\.apache\.solr/i, name: 'org.apache.solr stack trace' },
    { re: /org\.apache\.lucene/i, name: 'org.apache.lucene stack trace' },
    { re: /ParseException[^:]*XPath|ParseException[^:]*query|lucene.*ParseException/i, name: 'Lucene ParseException' },
    { re: /\bedismax\b.*error|\berror\b.*\bedismax\b/i, name: 'eDisMax parser error' },
    { re: /\bdismax\b.*error|\berror\b.*\bdismax\b/i, name: 'DisMax parser error' },
    { re: /invalid_query/i, name: 'invalid_query (Lucene parse error)' },
    { re: /SearchParseException/i, name: 'SearchParseException (Elasticsearch)' },
    { re: /QueryShardException/i, name: 'QueryShardException (Elasticsearch)' },
    { re: /parsing_exception.*lucene|lucene.*parsing_exception/i, name: 'Lucene parsing_exception' },
  ];

  for (const { re, name } of solrErrorPatterns) {
    if (re.test(respBody)) {
      findings.push({
        type: 'error',
        title: 'DETECT: Lucene/Solr Error in Response (' + name + ')',
        detail: 'Response contains Lucene/Solr error indicator: ' + name + '\nThis confirms a Lucene-based query engine is processing user input\nTest with: ) OR (*:*) AND (, {!lucene}*:*, {!edismax}text:test^999',
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection A2: Solr query template disclosure in error body ---
  const queryDisclosurePatterns = [
    { re: /\(app_metadata\.\w+:/, name: 'Auth0 Lucene query template (app_metadata)' },
    { re: /\(name:\s*[^\)]+\)/, name: 'Lucene field query in error body' },
    { re: /defType\s*=\s*(edismax|dismax|lucene|func)/i, name: 'Solr defType parameter disclosed' },
    { re: /\{!edismax[^}]*\}/, name: 'Solr eDisMax LocalParams in response' },
    { re: /\{!dismax[^}]*\}/, name: 'Solr DisMax LocalParams in response' },
    { re: /\{!lucene[^}]*\}/, name: 'Solr Lucene LocalParams in response' },
  ];

  for (const { re, name } of queryDisclosurePatterns) {
    if (re.test(respBody)) {
      findings.push({
        type: 'disclosure',
        title: 'DETECT: Solr Query Template Disclosed (' + name + ')',
        detail: 'Solr/Lucene query structure is visible in the response: ' + name + '\nQuery template disclosure enables targeted injection\nInject LocalParams: {!edismax v=$qq}&qq= or close the parenthesis and inject',
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection B: Solr response format indicators ---
  if (respContentType.includes('json') || respContentType.includes('xml')) {
    const hasSolrResponseHeader = /"responseHeader"\s*:\s*\{/.test(respBody) && /"QTime"\s*:\s*\d+/.test(respBody);
    const hasSolrResultFormat = /"numFound"\s*:\s*\d+/.test(respBody) && /"docs"\s*:\s*\[/.test(respBody);

    if (hasSolrResponseHeader) {
      findings.push({
        type: 'fingerprint',
        title: 'DETECT: Solr Response Format (responseHeader + QTime)',
        detail: 'Response contains Solr JSON envelope with "responseHeader" and "QTime" fields\nThis is the standard Solr/Lucene query response format\nMap all parameters passed to this endpoint and test for injection via q=, fq=, defType=',
        confidence: 'High',
      });
    }

    if (hasSolrResultFormat && !hasSolrResponseHeader) {
      findings.push({
        type: 'fingerprint',
        title: 'DETECT: Solr Search Result Format (numFound + docs)',
        detail: 'Response contains Solr search result format with "numFound" and "docs" fields\nConfirms Solr/Lucene search backend — test q= and fq= parameters for injection',
        confidence: 'Medium',
      });
    }
  }

  // --- Detection C: Solr/Lucene-specific request parameters ---
  const fullParams = '?' + query + ' ' + reqBody;

  const solrParamPatterns = [
    { re: /[?&]fq=/, name: 'fq= (Solr filter query)' },
    { re: /[?&]fl=/, name: 'fl= (Solr field list)' },
    { re: /[?&]wt=(json|xml|csv|ruby|php|phps|python|velocity|xslt)/i, name: 'wt= (Solr response writer)' },
    { re: /[?&]defType=(edismax|dismax|lucene|func|complexphrase)/i, name: 'defType= (Solr query parser)' },
    { re: /[?&]facet(\.|=|\.field=|\.range=|\.query=)/, name: 'facet (Solr facet parameter)' },
    { re: /[?&]qt=/, name: 'qt= (Solr query type / request handler)' },
    { re: /[?&]echoParams=/, name: 'echoParams= (Solr debug parameter)' },
  ];

  for (const { re, name } of solrParamPatterns) {
    if (re.test(fullParams)) {
      findings.push({
        type: 'surface',
        title: 'DETECT: Solr-Specific Parameter (' + name + ')',
        detail: 'Request contains Solr-specific query parameter: ' + name + '\nConfirms Apache Solr backend\nTest for LocalParams injection: {!func}max(1,2), parameter smuggling via defType override, fq= filter bypass',
        confidence: 'High',
      });
      break;
    }
  }

  // --- Detection C2: Solr/Elasticsearch paths ---
  const solrPathPatterns = [
    { re: /\/solr\//, name: '/solr/ admin/query path' },
    { re: /\/elasticsearch\//, name: '/elasticsearch/ path' },
    { re: /\/_search(\?|$|\/)/, name: '/_search Elasticsearch endpoint' },
    { re: /\/_msearch(\?|$|\/)/, name: '/_msearch multi-search endpoint' },
    { re: /\/api\/v2\/users\?q=/, name: 'Auth0 Lucene user search endpoint' },
    { re: /\/select(\?|$|\/)/, name: '/select Solr query handler' },
    { re: /\/query(\?|$|\/)/, name: '/query Solr v2 API handler' },
  ];

  for (const { re, name } of solrPathPatterns) {
    if (re.test(path)) {
      findings.push({
        type: 'surface',
        title: 'DETECT: Solr/Elasticsearch Path (' + name + ')',
        detail: 'Request path matches a known Solr or Elasticsearch query endpoint: ' + name + '\nMap all search parameters and probe for injection\nTest: q=*:*, q={!lucene}*:*, q=) OR (*:*) OR (',
        confidence: 'Medium',
      });
      break;
    }
  }

  // --- Detection C3: LocalParams syntax in any parameter value ---
  if (/\{!/.test(query) || /\{!/.test(reqBody)) {
    findings.push({
      type: 'surface',
      title: 'DETECT: Solr LocalParams Syntax in Request ({!...})',
      detail: 'Request contains Solr LocalParams syntax {! ... } in query or body\nLocalParams allow overriding the query parser and injecting arbitrary Solr functions\nTest: {!func}max(1,2), {!edismax v=$qq}&qq=*:*, {!xmlparser}<!DOCTYPE...>',
      confidence: 'High',
    });
  }

  // --- Detection D: Search endpoint with Lucene special characters ---
  const luceneSpecialChars = /[?&]q=[^&]*[\(\)\[\]\{\}\^\~\*\?\\\"]/;
  const searchEndpointPaths = /\/(search|find|query|lookup|api\/search|api\/find)\b/i;
  const isSearchEndpoint = searchEndpointPaths.test(path) || /[?&](q|query|search|term|keyword)=/.test('?' + query);

  if (isSearchEndpoint && luceneSpecialChars.test('?' + query)) {
    const luceneMatch = ('?' + query).match(/[?&](q|query|search|term|keyword)=([^&]*[\(\)\[\]\{\}\^\~\*\?\\\"]).*/i);
    const paramName = luceneMatch ? luceneMatch[1] : 'q';
    findings.push({
      type: 'surface',
      title: 'DETECT: Search Endpoint with Lucene Special Characters (' + paramName + '=)',
      detail: 'Search endpoint received a parameter value containing Lucene special characters: ' + paramName + '\nLucene syntax characters ( ) [ ] { } ^ ~ * ? \\ " in search input may trigger query injection\nTest: ) OR (*:*) AND (, " OR "a"="a, {!edismax}*:*',
      confidence: 'Medium',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = 'detect:hunt-lucene-solr-injection:' + host + ':' + path + ':' + slug;

    await sdk.findings.create({
      title: f.title,
      description: 'Host: ' + host + '\nPath: ' + path + '\nMethod: ' + method + '\nConfidence: ' + f.confidence + '\n' + f.detail + '\nSkill: ~/.claude/skills/lucene-injection/',
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
