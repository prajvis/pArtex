/**
 * OpenHunt Detection: GraphQL Introspection Detector
 * ID: hunt-graphql-introspection-detector
 * Category: Injection
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/graphql-injection/
 * Community overlap: introspection-query (that workflow GENERATES introspection payloads for active testing;
 *   this workflow passively DETECTS GraphQL endpoints and introspection responses in observed traffic)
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
  const query = request.getQuery() ?? '';
  const reqHeaders = lowerHeaders(request.getHeaders());
  const respHeaders = lowerHeaders(response.getHeaders());
  const reqBody = request.getBody()?.toText() ?? '';
  const respBody = response.getBody()?.toText() ?? '';
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // --- Detection A: Request-side GraphQL endpoint detection ---

  // A1: Known GraphQL path patterns
  const isGraphQLPath = /\/(graphql|gql|api\/graphql|v[0-9]+\/graphql|graphql\/v[0-9]+|query|__graphql)\b/i.test(path);

  // A2: POST with JSON body containing "query" field (GraphQL over HTTP)
  const isGraphQLPost = method === 'POST' &&
    reqContentType.includes('application/json') &&
    /["']query["']\s*:/.test(reqBody);

  // A3: GET request with ?query= parameter containing GraphQL syntax
  const queryParam = decodeURIComponent(query);
  const isGraphQLGet = method === 'GET' &&
    /[?&]query=/.test('?' + query) &&
    /[{]|__typename|mutation|subscription/.test(queryParam);

  if (isGraphQLPath || isGraphQLPost || isGraphQLGet) {
    const endpointReason = isGraphQLPath
      ? `GraphQL path pattern: ${path}`
      : isGraphQLPost
        ? 'POST request with JSON body containing "query" field'
        : 'GET request with ?query= parameter containing GraphQL syntax';

    findings.push({
      title: 'DETECT: GraphQL Endpoint Identified',
      detail: `GraphQL endpoint detected via request analysis\nReason: ${endpointReason}\nMethod: ${method} ${path}\nStatus: ${code}\nNext steps: Run introspection query, test for field suggestions, check for batch query support`,
      confidence: isGraphQLPath ? 'High' : 'Medium',
      slug: 'GraphQLEndpointIdentified',
    });
  }

  // --- Detection B: Response-side GraphQL response detection ---

  const isJSON = respContentType.includes('json') || respContentType.includes('graphql');
  const isHTML = respContentType.includes('html');

  if (isJSON && respBody.length > 0) {
    // B1: __typename field — definitive GraphQL indicator
    if (respBody.includes('"__typename"')) {
      findings.push({
        title: 'DETECT: GraphQL __typename in Response',
        detail: '__typename field present in JSON response — confirms GraphQL API\nThis field is automatically added by GraphQL type resolution\nEndpoint accepts GraphQL queries and returns typed results',
        confidence: 'High',
        slug: 'GraphQLTypenameInResponse',
      });
    }

    // B2: __schema — full introspection response
    if (respBody.includes('"__schema"') || respBody.includes('"queryType"')) {
      const hasSchema = respBody.includes('"__schema"');
      findings.push({
        title: hasSchema
          ? 'DETECT: GraphQL Introspection Response (__schema exposed)'
          : 'DETECT: GraphQL Schema Metadata in Response (queryType)',
        detail: hasSchema
          ? 'Full GraphQL schema introspection data returned in response\n__schema contains complete type system, all fields, and mutations\nExtract full schema: use graphql-voyager or graphdoc to visualize attack surface'
          : 'GraphQL schema metadata (queryType/mutationType) exposed in response\nPartial introspection data returned — map available operation types',
        confidence: 'High',
        slug: hasSchema ? 'GraphQLIntrospectionSchemaExposed' : 'GraphQLQueryTypeExposed',
      });
    }

    // B3: GraphQL error format — errors + message + locations/path/extensions
    const hasErrors = respBody.includes('"errors"');
    const hasMessage = respBody.includes('"message"');
    const hasLocations = respBody.includes('"locations"');
    const hasExtensions = respBody.includes('"extensions"');
    const hasPath = /"path"\s*:\s*\[/.test(respBody);

    if (hasErrors && hasMessage && (hasLocations || hasPath || hasExtensions)) {
      // Separate check: field suggestion within error
      const suggestionMatch = respBody.match(/Did you mean ["`']?(\w+)["`']?/i) ||
        respBody.match(/Cannot query field ["`'](\w+)["`'] on type ["`'](\w+)["`']/i);

      if (suggestionMatch) {
        findings.push({
          title: 'DETECT: GraphQL Field Suggestion Oracle Active',
          detail: `GraphQL error reveals schema via field suggestions: "${suggestionMatch[0].substring(0, 150)}"\nField suggestions allow schema reconstruction without introspection being enabled\nUse clairvoyance (https://github.com/nikitastupin/clairvoyance) for automated enumeration`,
          confidence: 'High',
          slug: 'GraphQLFieldSuggestionOracle',
        });
      } else {
        findings.push({
          title: 'DETECT: GraphQL Error Format in Response',
          detail: 'Response matches GraphQL error envelope format (errors[].message + locations/path/extensions)\nConfirms GraphQL server even without data field\nTest for introspection, field enumeration, and injection via error messages',
          confidence: 'Medium',
          slug: 'GraphQLErrorFormatInResponse',
        });
      }
    }
  }

  // --- Detection C: GraphQL IDE / Playground detection ---
  if (isHTML && respBody.length > 0) {
    const idePatterns = [
      { re: /<title>GraphiQL<\/title>/i, name: 'GraphiQL IDE' },
      { re: /graphql[\s-]*playground/i, name: 'GraphQL Playground' },
      { re: /id\s*=\s*["']graphiql["']/i, name: 'GraphiQL (div mount)' },
      { re: /<div[^>]+id\s*=\s*["']graphiql["']/i, name: 'GraphiQL (div mount)' },
      { re: /graphql-playground/i, name: 'GraphQL Playground (npm)' },
      { re: /altair[\s-]*graphql/i, name: 'Altair GraphQL Client' },
      { re: /graphql[\s-]*voyager/i, name: 'GraphQL Voyager' },
    ];

    for (const { re, name } of idePatterns) {
      if (re.test(respBody)) {
        findings.push({
          title: `DETECT: GraphQL IDE / Playground Accessible (${name})`,
          detail: `${name} is publicly accessible at ${path}\nAllows interactive schema exploration, query execution, and mutation testing\nShould not be exposed in production — extract full schema from playground`,
          confidence: 'High',
          slug: 'GraphQLIDEPlayground' + name.replace(/[^a-zA-Z0-9]/g, '').substring(0, 20),
        });
        break; // One IDE finding per response
      }
    }
  }

  // --- Detection D: Batch query support ---
  if (method === 'POST' && isGraphQLPost) {
    const trimmedReq = reqBody.trim();
    if (trimmedReq.startsWith('[') && /"query"\s*:/.test(trimmedReq)) {
      findings.push({
        title: 'DETECT: GraphQL Batch Query Detected',
        detail: 'POST body is a JSON array of GraphQL operations — batch query support confirmed\nBatch queries enable:\n- Rate limit bypass (many mutations in one HTTP request)\n- Timing attacks via aliased parallel queries\n- Resource exhaustion via large batches\nTest: send array of 100+ identical mutations to bypass per-request rate limits',
        confidence: 'High',
        slug: 'GraphQLBatchQueryDetected',
      });
    }

    // Multiple aliases in a single query body
    const aliasCount = (reqBody.match(/\b\w+\s*:\s*\w+\s*[({]/g) ?? []).length;
    if (aliasCount >= 3 && !trimmedReq.startsWith('[')) {
      findings.push({
        title: 'DETECT: GraphQL Alias Abuse Pattern',
        detail: `Query contains ${aliasCount} aliases — multiple field resolution in single request\nAliases bypass per-field rate limits and enable brute-force attacks\nTest for alias-based credential stuffing on login/auth mutations`,
        confidence: 'Medium',
        slug: 'GraphQLAliasAbusePattern',
      });
    }
  }

  // --- Detection E: Introspection explicitly blocked ---
  if (isJSON && respBody.length > 0) {
    const introspectionBlockedPatterns = [
      /introspection (is not allowed|has been disabled|is disabled)/i,
      /introspection queries are disabled/i,
      /GraphQL introspection is not allowed/i,
      /Introspection not supported/i,
    ];

    for (const re of introspectionBlockedPatterns) {
      if (re.test(respBody)) {
        findings.push({
          title: 'DETECT: GraphQL Endpoint with Introspection Disabled',
          detail: 'GraphQL endpoint confirmed — introspection is explicitly disabled\nThis is a GraphQL endpoint worth mapping despite the restriction\nBypass techniques:\n- Field suggestion enumeration (clairvoyance)\n- Try \\n or whitespace before __schema to bypass naive blocking\n- Check for development/staging endpoints with introspection enabled\n- Look for __schema in cached/logged responses',
          confidence: 'High',
          slug: 'GraphQLIntrospectionDisabled',
        });
        break;
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-graphql-introspection:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n\n${f.detail}\n\nSkill: ~/.claude/skills/graphql-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
