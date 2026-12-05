/**
 * OpenHunt Detection: Cloud Resource Exposure
 * ID: hunt-cloud-resource-exposure
 * Category: Cloud & Infrastructure
 * Colour: #f97316
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/web-cache-deception/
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
  const respHeaders = lowerHeaders(response.getHeaders());
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // --- Detection 1: AWS S3 bucket URLs ---
  const s3Patterns = [
    /([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.s3[.-]([a-z0-9-]+)?\.?amazonaws\.com/gi,
    /s3[.-]([a-z0-9-]+)?\.?amazonaws\.com\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])/gi,
  ];
  for (const re of s3Patterns) {
    const match = re.exec(respBody);
    if (match) {
      findings.push({
        title: 'DETECT: AWS S3 Bucket URL in Response',
        detail: `S3 reference: ${match[0].substring(0, 200)}\nTest bucket for public read/write: aws s3 ls s3://<bucket> --no-sign-request\nCheck for directory listing, file enumeration, and upload permissions`,
        confidence: 'Medium',
      });
      break;
    }
  }

  // --- Detection 2: CloudFront distribution ---
  const cfMatch = respBody.match(/[a-z0-9]+\.cloudfront\.net/gi);
  if (cfMatch) {
    findings.push({
      title: 'DETECT: AWS CloudFront Distribution in Response',
      detail: `CloudFront URL: ${cfMatch[0]}\nMap the origin behind CloudFront — may be an S3 bucket or internal service`,
      confidence: 'Low',
    });
  }

  // --- Detection 3: EC2/cloud metadata endpoint references ---
  if (/169\.254\.169\.254/g.test(respBody) || /metadata\.google\.internal/gi.test(respBody)) {
    const metaMatch = respBody.match(/(169\.254\.169\.254|metadata\.google\.internal)/i);
    findings.push({
      title: 'DETECT: Cloud Metadata Endpoint Reference',
      detail: `Metadata URL found: ${metaMatch?.[0]}\nIf user-controlled input reaches this URL via SSRF, instance credentials can be stolen\nIMDS v1 (AWS) is directly exploitable; v2 requires a PUT with token header`,
      confidence: 'High',
    });
  }

  // --- Detection 4: AWS ARNs ---
  const arnMatch = respBody.match(/arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s"'<]+/);
  if (arnMatch) {
    findings.push({
      title: 'DETECT: AWS ARN Exposed in Response',
      detail: `ARN: ${arnMatch[0].substring(0, 200)}\nExposes AWS account ID and service structure\nUse the account ID for cross-account enumeration`,
      confidence: 'Medium',
    });
  }

  // --- Detection 5: GCS bucket URLs ---
  const gcsMatch = respBody.match(/storage\.googleapis\.com\/[a-z0-9][a-z0-9._-]+/gi)
    || respBody.match(/[a-z0-9][a-z0-9._-]+\.storage\.googleapis\.com/gi);
  if (gcsMatch) {
    findings.push({
      title: 'DETECT: GCP Storage Bucket in Response',
      detail: `GCS reference: ${gcsMatch[0].substring(0, 200)}\nTest: curl https://storage.googleapis.com/<bucket>/ for directory listing`,
      confidence: 'Medium',
    });
  }

  // --- Detection 6: Azure Blob Storage ---
  const azureMatch = respBody.match(/[a-z0-9]+\.blob\.core\.windows\.net/gi);
  if (azureMatch) {
    findings.push({
      title: 'DETECT: Azure Blob Storage in Response',
      detail: `Azure Blob: ${azureMatch[0]}\nTest: curl '<url>?restype=container&comp=list' for container listing`,
      confidence: 'Medium',
    });
  }

  // --- Detection 7: Firebase URLs ---
  const firebasePatterns = [
    /[a-z0-9-]+\.firebaseio\.com/gi,
    /[a-z0-9-]+\.firebaseapp\.com/gi,
    /[a-z0-9-]+\.web\.app/gi,
  ];
  for (const re of firebasePatterns) {
    const match = re.exec(respBody);
    if (match) {
      findings.push({
        title: 'DETECT: Firebase Resource in Response',
        detail: `Firebase URL: ${match[0]}\nTest: curl '${match[0]}/.json' for unauthenticated database read\nCheck Firestore rules for public read/write`,
        confidence: 'Medium',
      });
      break;
    }
  }

  // --- Detection 8: AWS Cognito pool IDs ---
  const cognitoMatch = respBody.match(/[a-z]{2}-[a-z]+-\d{1}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/);
  if (cognitoMatch) {
    findings.push({
      title: 'DETECT: AWS Cognito Pool ID Exposed',
      detail: `Cognito ID: ${cognitoMatch[0]}\nCognito Identity Pool IDs enable unauthenticated role assumption if configured with guest access`,
      confidence: 'Medium',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-cloud-exposure:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Enumerate cloud resources for misconfigurations (public access, directory listing, writable buckets)\nSkill: ~/.claude/skills/web-cache-deception/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
