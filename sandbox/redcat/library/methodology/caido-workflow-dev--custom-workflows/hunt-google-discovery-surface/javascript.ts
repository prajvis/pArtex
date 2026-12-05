/**
 * OpenHunt Detection: Google Discovery Document Surface
 * ID: hunt-google-discovery-surface
 * Category: Cloud & Infrastructure
 * Colour: #3b82f6
 * Dedup: per-host-path-slug (multi-finding)
 * Skill refs: skills/google-discovery-documents/
 * Community overlap: none
 *
 * Detects two high-value Google discovery-related signals:
 *   1. /$discovery/rest fetches — surface for method enumeration
 *   2. ?labels=PANTHEON (and other visibility labels) — expanded surface
 *      gating that is not access-controlled
 *
 * Either signal is a candidate for sibling-host expansion (compare
 * googleapis.com / clients6.google.com / sandbox.googleapis.com / -pa
 * variants) and label-variant expansion (try other labels not yet seen).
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

  if ((response.getBody()?.length ?? 0) > 2000000) return; // discovery docs can be larger than the default 500K cap

  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  const host = request.getHost();
  const path = request.getPath();
  const query = request.getQuery() ?? '';
  const code = response.getCode();
  const respBody = response.getBody()?.toText() ?? '';

  // Only fire on Google-owned hosts to keep noise low
  const isGoogleHost = /\.(googleapis|google|youtube|gmail|android|chromium|withgoogle|googleusercontent|clients6\.google)\.com$/i.test(host)
    || /\.googleadservices\.com$/i.test(host);
  if (!isGoogleHost) return;

  const findings = [];

  // --- 1. /$discovery/rest fetch ---
  if (/\/\$discovery\/rest/i.test(path) || /\/%24discovery\/rest/i.test(path)) {
    let methodCount = null;
    let title = null;
    let description = null;
    let isPrivate = false;

    if (code === 200 && contentType.includes('json')) {
      try {
        const doc = JSON.parse(respBody);
        title = doc.title || null;
        description = doc.description || null;
        isPrivate = /private/i.test(description ?? '') || /\bgo\//i.test(description ?? '');
        // Count methods
        const ids = [];
        const walk = (n) => {
          if (n && typeof n === 'object') {
            if (Array.isArray(n)) {
              for (const v of n) walk(v);
            } else {
              if (typeof n.id === 'string' && typeof n.path === 'string') ids.push(n.id);
              for (const v of Object.values(n)) walk(v);
            }
          }
        };
        walk(doc);
        methodCount = ids.length;
      } catch (_) {
        // not JSON or malformed; ignore
      }
    }

    const methodSummary = methodCount !== null ? ` (${methodCount} methods)` : '';
    const privateMarker = isPrivate ? ' [PRIVATE API]' : '';
    findings.push({
      title: `DETECT: Google Discovery Document Fetched${methodSummary}${privateMarker}`,
      slug: 'discovery-fetch',
      detail: [
        `Host: ${host}`,
        `Discovery URL: ${request.getUrl()}`,
        title ? `Doc title: ${title}` : '',
        description ? `Doc description: ${description}` : '',
        methodCount !== null ? `Methods exposed: ${methodCount}` : 'Could not parse method count (response may be non-JSON or 4xx).',
        '',
        `Next:`,
        `  1. Save this discovery doc as a baseline.`,
        `  2. Diff the method list against URL paths the JS actually calls on ${host} — the delta is untested attack surface.`,
        `  3. Try sibling hosts: replace .googleapis.com with .clients6.google.com / .sandbox.googleapis.com / -pa.googleapis.com.`,
        `  4. Try labelled variants: add ?labels=PANTHEON / INTERNAL / GAS / GMAIL / ALPHA / BETA / PARTNER and diff method lists.`,
        `  5. For nested message types referenced as type.googleapis.com/<package>.<Message>, look up the proto in https://github.com/googleapis/googleapis or use req2proto for google.internal.* packages.`,
        `See skills/google-discovery-documents/`,
      ].filter(Boolean).join('\n'),
      confidence: 'High',
    });
  }

  // --- 2. Visibility-label query parameter ---
  // Match ?labels=<value> or &labels=<value>
  const labelMatch = query.match(/(?:^|&)labels=([A-Za-z0-9_,]+)/);
  if (labelMatch) {
    const labelValue = labelMatch[1];
    findings.push({
      title: `DETECT: Google Visibility Label "${labelValue}" in Query`,
      slug: `label-${labelValue.replace(/[^A-Za-z0-9]/g, '').substring(0, 20).toLowerCase()}`,
      detail: [
        `Visibility label: ${labelValue}`,
        `Host: ${host}`,
        `Path: ${path}`,
        ``,
        `?labels=<value> is a feature flag, NOT an access control boundary. Servers register additional methods at request time when the label is present. Anyone with a working API key can call the labeled methods.`,
        ``,
        `Next:`,
        `  1. Fetch the discovery document with and without this label and diff method lists.`,
        `     Example: GET ${host}/$discovery/rest?key=<KEY>&labels=${labelValue}`,
        `  2. Try other labels not yet seen: PANTHEON, INTERNAL, GAS, GMAIL, ALPHA, BETA, PARTNER, EXTERNAL.`,
        `  3. The labeled method delta is high-priority attack surface (often internal-only methods exposed via the same auth as public methods).`,
        `See skills/google-api-authentication/references/visibility-labels-pantheon.md`,
      ].join('\n'),
      confidence: 'High',
    });
  }

  // --- 3. /$rpc/ Proto-over-HTTP RPC endpoint ---
  if (/\/\$rpc\//i.test(path) || /\/%24rpc\//i.test(path)) {
    // Extract service and method from URL like /$rpc/google.cloud.X.v1.Service/Method
    const rpcMatch = path.match(/\$rpc\/([A-Za-z0-9_.]+)\/([A-Za-z0-9_]+)/);
    if (rpcMatch) {
      const service = rpcMatch[1];
      const method = rpcMatch[2];
      findings.push({
        title: `DETECT: Google Proto-over-HTTP RPC Endpoint`,
        slug: 'rpc-endpoint',
        detail: [
          `Host: ${host}`,
          `Service: ${service}`,
          `Method: ${method}`,
          ``,
          `Service name is the protobuf package + service. Cross-reference https://github.com/googleapis/googleapis for the full proto definition (request/response messages, scopes, HTTP bindings).`,
          `For google.internal.* packages (no public proto), use req2proto with -p ${service}.<RequestMessage> against the ProtoJSON variant of this endpoint.`,
          ``,
          `Switch Content-Type to application/json+protobuf and probe with [1,2,...,30] body to invoke the schema-leaking error oracle.`,
          `See skills/google-protobuf/references/proto-over-http-format.md`,
        ].join('\n'),
        confidence: 'High',
      });
    }
  }

  // --- Create findings with dedup ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-google-discovery-surface:${host}:${path}:${f.slug}`;
    const exists = await sdk.findings.exists({ dedupeKey });
    if (exists) continue;

    await sdk.findings.create({
      title: f.title,
      description: [
        `Host: ${host}`,
        `Path: ${path}`,
        `Confidence: ${f.confidence}`,
        f.detail,
        `Skill: ~/.claude/skills/google-discovery-documents/`,
      ].join('\n'),
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
