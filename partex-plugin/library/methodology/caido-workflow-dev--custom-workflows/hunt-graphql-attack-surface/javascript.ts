/**
 * OpenHunt Detection: GraphQL Attack Surface
 * ID: hunt-graphql-attack-surface
 * Category: Cloud & Infrastructure
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/graphql-injection/
 * Community overlap: introspection-query (complements — this covers attack surface beyond introspection)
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
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Only analyze JSON responses or GraphQL-related paths
  const isGraphQLPath = /\/(graphql|gql|api\/graphql|query)\b/i.test(path);
  const isJSON = contentType.includes('json');
  const isHTML = contentType.includes('html');

  if (!isGraphQLPath && !isJSON && !isHTML) return;

  const findings = [];

  // --- Detection 1: GraphQL endpoint identification via response structure ---
  if (isJSON && (respBody.includes('"data"') || respBody.includes('"errors"'))) {
    // Check for __typename (confirms GraphQL)
    if (respBody.includes('__typename')) {
      findings.push({
        title: 'DETECT: GraphQL Endpoint Confirmed',
        detail: `Response contains __typename field — confirmed GraphQL API\nEndpoint: ${method} ${path}\nTest for: introspection, batch queries, query depth attacks, IDOR via node IDs`,
        confidence: 'High',
      });
    }

    // Field suggestion errors (leaks schema info without introspection)
    const suggestionMatch = respBody.match(/Did you mean\s*\\?["']?(\w+)\\?["']?/i)
      || respBody.match(/Cannot query field\s*\\?["'](\w+)\\?["']\s*on type\s*\\?["'](\w+)\\?["']/i);
    if (suggestionMatch) {
      findings.push({
        title: 'DETECT: GraphQL Field Suggestion Leak',
        detail: `Error reveals schema: ${suggestionMatch[0].substring(0, 200)}\nField suggestions allow schema reconstruction without introspection\nUse tools like clairvoyance for automated schema extraction`,
        confidence: 'High',
      });
    }

    // Deprecated field usage warnings
    if (respBody.includes('@deprecated') || respBody.includes('"isDeprecated":true') || respBody.includes('"deprecationReason"')) {
      findings.push({
        title: 'DETECT: GraphQL Deprecated Fields Exposed',
        detail: `Response references deprecated fields — these often lack security controls\nDeprecated fields may bypass authorization checks applied only to newer field versions`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 2: Batch query support (array POST body) ---
  if (method === 'POST' && isGraphQLPath) {
    const trimmedReq = reqBody.trim();
    if (trimmedReq.startsWith('[') && trimmedReq.includes('"query"')) {
      findings.push({
        title: 'DETECT: GraphQL Batch Query Support',
        detail: `Batch query array detected in POST body\nBatch queries enable: brute-force bypassing rate limits and authorization testing with multiple operations per request\nTest: send array of mutations with different user contexts to test per-query authorization`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 3: GraphiQL / Playground / Debug interfaces ---
  if (isHTML) {
    const debugPatterns = [
      [/<title>GraphiQL<\/title>/i, 'GraphiQL IDE'],
      [/graphql[\s-]*playground/i, 'GraphQL Playground'],
      [/id\s*=\s*["']graphiql["']/i, 'GraphiQL IDE'],
      [/altair[\s-]*graphql/i, 'Altair GraphQL Client'],
      [/graphql[\s-]*voyager/i, 'GraphQL Voyager (schema visualization)'],
      [/graphql-explorer/i, 'GraphQL Explorer'],
    ];
    for (const [pattern, name] of debugPatterns) {
      if (pattern.test(respBody)) {
        findings.push({
          title: `DETECT: GraphQL Debug Interface (${name})`,
          detail: `${name} accessible at ${path}\nDebug interfaces allow interactive schema exploration and query execution\nShould not be exposed in production`,
          confidence: 'High',
        });
        break;
      }
    }
  }

  // --- Detection 4: Subscription endpoint (WebSocket GraphQL) ---
  if (isGraphQLPath && (respBody.includes('"subscriptionType"') || respBody.includes('"Subscription"'))) {
    findings.push({
      title: 'DETECT: GraphQL Subscription Support',
      detail: `GraphQL subscriptions detected — WebSocket-based real-time queries\nTest for: unauthorized subscription to sensitive data streams, data leakage via real-time event monitoring`,
      confidence: 'Medium',
    });
  }

  // --- Detection 5: Query complexity/depth errors (indicates limits exist but are testable) ---
  if (respBody.includes('query depth') || respBody.includes('complexity limit') || respBody.includes('too complex') || respBody.includes('max depth')) {
    findings.push({
      title: 'DETECT: GraphQL Query Depth/Complexity Limits',
      detail: `Server enforces query limits: "${respBody.match(/(query depth|complexity limit|too complex|max depth)[^"]{0,100}/i)?.[0] ?? 'limit detected'}"\nLimits exist but may be bypassable with fragment spreading, aliases, or batch queries`,
      confidence: 'Low',
    });
  }

  // --- Detection 5b: GraphQL query cost in extensions ---
  const costMatch = respBody.match(/"requestedQueryCost"\s*:\s*(\d+)/);
  if (costMatch) {
    const cost = parseInt(costMatch[1], 10);
    if (cost > 1000) {
      findings.push({
        title: 'DETECT: GraphQL High Query Cost Accepted',
        detail: `Query cost ${cost} accepted by server\nHigh-cost queries may extract large datasets in a single request\nTest with deeply nested queries to extract related data across authorization boundaries`,
        confidence: 'Medium',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-graphql-attack:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Run introspection query to enumerate schema. Test for authorization bypass on sensitive fields/mutations. Test batch query alias abuse for data extraction.\nSkill: ~/.claude/skills/graphql-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
