/**
 * OpenHunt Detection: GraphQL Batching Abuse
 * ID: hunt-graphql-batching-abuse
 * Category: Injection
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/graphql-injection/
 * Community overlap: none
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

  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const binaryTypes = ['image/', 'font/', 'audio/', 'video/', 'application/octet-stream', 'application/zip', 'application/pdf'];
  if (binaryTypes.some(t => contentType.includes(t))) return;

  const host = request.getHost();
  const path = request.getPath();
  const reqBody = request.getBody()?.toText() ?? '';
  const respBody = response.getBody()?.toText() ?? '';

  const findings = [];

  // Detection 1: Request contains a batched GraphQL array payload
  const trimmedReq = reqBody.trim();
  if (trimmedReq.startsWith('[') && trimmedReq.includes('"query"')) {
    let queryCount = 0;
    try {
      const parsed = JSON.parse(trimmedReq);
      if (Array.isArray(parsed)) {
        queryCount = parsed.filter(item => item && typeof item.query === 'string').length;
      }
    } catch (_) {
      // Fallback: count occurrences of "query" keys
      const matches = trimmedReq.match(/"query"\s*:/g);
      queryCount = matches ? matches.length : 0;
    }

    if (queryCount >= 2) {
      let detail = `Batched GraphQL request detected with ${queryCount} queries in a single array payload.\nThis enables rate-limit bypass — a single HTTP request executes multiple operations, potentially bypassing per-request auth controls.`;

      // Check for rate-limit headers
      const rateLimitHeaders = ['x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset', 'ratelimit-limit', 'ratelimit-remaining'];
      const foundRateLimitHeaders = rateLimitHeaders.filter(h => respHeaders[h]);
      if (foundRateLimitHeaders.length > 0) {
        const headerValues = foundRateLimitHeaders.map(h => `${h}: ${respHeaders[h][0]}`).join(', ');
        detail += `\nRate-limit headers present: ${headerValues}\nVerify whether rate limiting applies per-query or per-request — batching may bypass per-request limits.`;
      } else {
        detail += '\nNo rate-limit headers detected — endpoint may have no rate limiting at all.';
      }

      // Check if response is also an array (confirms batching is processed)
      const trimmedResp = respBody.trim();
      if (trimmedResp.startsWith('[{') || trimmedResp.startsWith('[ {')) {
        detail += '\nResponse is an array of results, confirming the server processes batched queries.';
        findings.push({
          title: 'DETECT: GraphQL Batching Accepted',
          detail,
          confidence: 'High',
          slug: 'accepted',
        });
      } else {
        findings.push({
          title: 'DETECT: GraphQL Batching Attempted',
          detail,
          confidence: 'Medium',
          slug: 'attempted',
        });
      }
    }
  }

  for (const f of findings) {
    const dedupeKey = `detect:hunt-graphql-batching:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Send a batched array of login mutations to test rate-limit bypass, and verify authorization enforcement per-query vs per-request\nSkill: ~/.claude/skills/graphql-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
