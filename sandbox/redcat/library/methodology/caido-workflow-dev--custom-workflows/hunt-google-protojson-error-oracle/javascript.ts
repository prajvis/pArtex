/**
 * OpenHunt Detection: Google ProtoJSON Error Oracle Leak
 * ID: hunt-google-protojson-error-oracle
 * Category: Information Disclosure
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: skills/google-protobuf/
 * Community overlap: none
 *
 * Detects Google ProtoJSON parser error responses that leak field schema
 * information via "Invalid value at '<field>' (TYPE_<X>), <index>" patterns.
 * These responses come "for free" — any time the JS frontend or a probe
 * sends a malformed body to a ProtoJSON endpoint, the server returns the
 * full top-level field schema. This is the foundation of the YouTube
 * creator-emails ($20k) and many other Google PII bugs.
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
  const respBody = response.getBody()?.toText() ?? '';

  // Only fire on Google API hosts to keep noise low
  const isGoogleHost = /\.(googleapis|google|youtube|gmail|android|chromium|withgoogle|googleusercontent|clients6\.google)\.com$/i.test(host)
    || /\.googleadservices\.com$/i.test(host)
    || /\.doubleclick\.net$/i.test(host);
  if (!isGoogleHost) return;

  // Match the canonical ProtoJSON error pattern; tolerate single or double quotes around the field name
  const fieldRegex = /Invalid value at\s+['"]([^'"\n]+)['"]\s*\(([^)]+)\)(?:\s*,\s*(\d+))?/g;
  const fields = [];
  let m;
  while ((m = fieldRegex.exec(respBody)) !== null) {
    fields.push({
      name: m[1],
      type: m[2],
      index: m[3] ? parseInt(m[3], 10) : null,
    });
    if (fields.length > 200) break; // sanity cap
  }

  if (fields.length === 0) return;

  // Extract any nested message type references for cross-reference hints
  const nestedTypes = [];
  const nestedRegex = /type\.googleapis\.com\/([A-Za-z0-9_.]+)/g;
  let nm;
  while ((nm = nestedRegex.exec(respBody)) !== null) {
    if (!nestedTypes.includes(nm[1])) nestedTypes.push(nm[1]);
    if (nestedTypes.length > 50) break;
  }

  // Detect oneof leakage
  const oneofMatch = respBody.match(/cannot have multiple fields set in oneof\s+['"]([^'"]+)['"]/i);

  // Build a compact summary for the finding description (limit length to keep findings readable)
  const fieldSummary = fields.slice(0, 30).map(f => {
    const idxStr = f.index !== null ? `#${f.index} ` : '';
    return `  ${idxStr}${f.name}: ${f.type}`;
  }).join('\n') + (fields.length > 30 ? `\n  ...and ${fields.length - 30} more` : '');

  const nestedSummary = nestedTypes.length > 0
    ? '\nNested message types referenced:\n' + nestedTypes.slice(0, 10).map(t => `  - ${t}`).join('\n') + (nestedTypes.length > 10 ? `\n  ...and ${nestedTypes.length - 10} more` : '')
    : '';

  const oneofSummary = oneofMatch ? `\noneof group leaked: "${oneofMatch[1]}"` : '';

  const dedupeKey = `detect:hunt-google-protojson-error-oracle:${host}:${path}`;
  const exists = await sdk.findings.exists({ dedupeKey });
  if (exists) return;

  await sdk.findings.create({
    title: `DETECT: Google ProtoJSON Schema Leak (${fields.length} field${fields.length === 1 ? '' : 's'})`,
    description: [
      `Host: ${host}`,
      `Path: ${path}`,
      `Confidence: High`,
      `Google ProtoJSON parser leaked top-level field schema in error response.`,
      `Each "Invalid value at '<field>' (TYPE_<X>), <N>" line reveals a proto field name, type, and index.`,
      ``,
      `Fields leaked (${fields.length} total):`,
      fieldSummary,
      nestedSummary,
      oneofSummary,
      ``,
      `Next step: probe the endpoint with [1,2,...,30] (or [true,...]) ProtoJSON body to map`,
      `the full schema, then look for hidden boolean parameters (includeSuspended, includeRedacted,`,
      `internalView, etc.) that flip privacy redaction.`,
      `Use req2proto for automated recursive recovery: https://github.com/ddd/req2proto`,
      `Skill: ~/.claude/skills/google-protobuf/`,
    ].join('\n'),
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
