/**
 * OpenHunt Detection: IDOR Surface Mapper
 * ID: hunt-idor-surface-mapper
 * Category: Access Control
 * Colour: #3b82f6
 * Dedup: per-host-pattern
 * Skill refs: ~/.claude/skills/insecure-direct-object-references/
 * Community overlap: gap-sus-params (complements — this maps resource identifier patterns and normalizes paths for IDOR-specific dedup rather than flagging generic suspicious parameters)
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
  const query = request.getQuery();
  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip 5xx responses
  if (code >= 500) return;

  // Skip static assets
  const staticExts = /\.(css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|map|webp|avif|mp4|webm|mp3|pdf)(\?|$)/i;
  if (staticExts.test(path)) return;

  const findings = [];
  const segments = path.split('/').filter(Boolean);

  // --- Path normalization for dedup ---
  const numericIdRegex = /^\d{2,}$/;
  const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const mongoOidRegex = /^[0-9a-f]{24}$/i;

  const normalizedSegments = segments.map(seg => {
    if (uuidRegex.test(seg)) return ':uuid';
    if (mongoOidRegex.test(seg)) return ':oid';
    if (numericIdRegex.test(seg)) return ':id';
    return seg;
  });
  const normalizedPath = '/' + normalizedSegments.join('/');

  // --- Detection 1: Numeric sequential IDs in path ---
  const numericIds = [];
  for (let i = 0; i < segments.length; i++) {
    if (numericIdRegex.test(segments[i])) {
      const context = segments[i - 1] ?? '(root)';
      numericIds.push({ value: segments[i], context });
    }
  }

  if (numericIds.length > 0) {
    const isMutating = ['PUT', 'PATCH', 'DELETE'].includes(method);
    findings.push({
      title: `DETECT: Numeric ID in Path${isMutating ? ` (${method})` : ''}`,
      detail: `Path: ${path}\nIDs found: ${numericIds.map(n => `${n.context}/${n.value}`).join(', ')}\nNormalized pattern: ${normalizedPath}\nMethod: ${method}${isMutating ? ' — MUTATING method on resource ID is high-value IDOR target' : ''}\nTest: Replace ID with another user's resource ID to check authorization`,
      confidence: isMutating ? 'High' : 'Medium',
    });
  }

  // --- Detection 2: UUIDs in path ---
  const uuids = segments.filter(seg => uuidRegex.test(seg));
  if (uuids.length > 0) {
    findings.push({
      title: 'DETECT: UUID Resource Identifier in Path',
      detail: `Path: ${path}\nUUIDs: ${uuids.join(', ')}\nNormalized pattern: ${normalizedPath}\nUUIDs are harder to enumerate but not immune to IDOR — check if UUIDs leak in other responses, emails, or shared links`,
      confidence: 'Low',
    });
  }

  // --- Detection 3: MongoDB ObjectIds in path ---
  const oids = segments.filter(seg => mongoOidRegex.test(seg) && !uuidRegex.test(seg));
  if (oids.length > 0) {
    findings.push({
      title: 'DETECT: MongoDB ObjectId in Path',
      detail: `Path: ${path}\nObjectIds: ${oids.join(', ')}\nNormalized pattern: ${normalizedPath}\nMongoDB ObjectIds encode timestamp and are partially predictable — extract the timestamp component and attempt sequential enumeration`,
      confidence: 'Medium',
    });
  }

  // --- Detection 4: ID query parameters ---
  if (query) {
    const idParams = [
      'id', 'user_id', 'userId', 'account_id', 'accountId',
      'order_id', 'orderId', 'org_id', 'orgId', 'team_id', 'teamId',
      'resource_id', 'resourceId', 'file_id', 'fileId',
      'customer_id', 'customerId', 'profile_id', 'profileId',
      'document_id', 'documentId', 'project_id', 'projectId',
      'invoice_id', 'invoiceId', 'record_id', 'recordId'
    ];

    const params = new URLSearchParams(query);
    const foundIdParams = [];
    for (const paramName of idParams) {
      const val = params.get(paramName);
      if (val) {
        foundIdParams.push({ name: paramName, value: val });
      }
    }

    if (foundIdParams.length > 0) {
      findings.push({
        title: `DETECT: ID Query Parameters (${foundIdParams.map(p => p.name).join(', ')})`,
        detail: `Path: ${path}\nID params: ${foundIdParams.map(p => `${p.name}=${p.value}`).join(', ')}\nQuery parameters with resource identifiers are classic IDOR vectors — replace values with IDs belonging to other users/resources`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 5: JSON response with multiple ID fields (enumerable collection) ---
  if (contentType.includes('json')) {
    const respBody = response.getBody()?.toText() ?? '';
    if (respBody.length > 0) {
      const idFieldRegex = /"(?:id|user_id|userId|owner_id|ownerId|account_id|accountId|author_id|authorId|creator_id|creatorId)"\s*:/g;
      const matches = respBody.match(idFieldRegex) ?? [];
      const uniqueFields = [...new Set(matches.map(m => m.match(/"([^"]+)"/)?.[1]))];

      if (uniqueFields.length >= 2) {
        findings.push({
          title: `DETECT: Enumerable Collection (${uniqueFields.length} ID fields)`,
          detail: `Path: ${path}\nID fields in response: ${uniqueFields.join(', ')}\nMultiple ID fields suggest an enumerable collection — use disclosed IDs to access other users' resources\nCheck if these IDs appear in other endpoints as path/query parameters`,
          confidence: 'Medium',
        });
      }

      // --- Detection 6: GraphQL node IDs (base64 gid://) ---
      const base64GidRegex = /"[A-Za-z0-9+/]{8,}={0,2}"/g;
      const b64Matches = respBody.match(base64GidRegex) ?? [];
      let gidFound = false;
      for (const b64 of b64Matches.slice(0, 20)) {
        try {
          const decoded = atob(b64.replace(/"/g, ''));
          if (decoded.startsWith('gid://')) {
            gidFound = true;
            break;
          }
        } catch {
          // Not valid base64
        }
      }

      if (gidFound) {
        findings.push({
          title: 'DETECT: GraphQL Global Node IDs',
          detail: `Path: ${path}\nBase64-encoded gid:// identifiers detected in response\nGraphQL node IDs can be decoded to reveal resource type and numeric ID\nTest: decode IDs, modify the numeric component, re-encode, and submit to check authorization`,
          confidence: 'Medium',
        });
      }
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-idor-surface:${host}:${normalizedPath}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nNormalized: ${normalizedPath}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Replay the request with a different user's session and verify if the same resource is returned. For mutating methods, attempt to modify another user's resource.\nSkill: ~/.claude/skills/insecure-direct-object-references/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
