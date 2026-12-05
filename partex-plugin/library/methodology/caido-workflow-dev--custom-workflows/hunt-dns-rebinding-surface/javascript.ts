/**
 * OpenHunt Detection: DNS Rebinding Surface
 * ID: hunt-dns-rebinding-surface
 * Category: Server-Side Request
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/dns-rebinding/
 * Community overlap: none
 */
export async function run({ request, response }, sdk) {
  if (!response) return;

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const host = request.getHost();
  const path = request.getPath();
  const method = request.getMethod();
  const code = response.getCode();
  const port = request.getPort();
  const query = request.getQuery();
  const roundtrip = response.getRoundtripTime();
  const respBody = response.getBody()?.toText() ?? '';
  const respBodyLower = respBody.toLowerCase();

  const findings = [];

  // --- Detection 1: IMDS / cloud metadata access indicators in response ---
  const imdsPatterns = [
    'iam/security-credentials', 'instance-identity',
    'meta-data/ami-id', 'meta-data/hostname', 'meta-data/local-ipv4',
    'computemetadata', 'metadata-flavor',
  ];
  const imdsHit = imdsPatterns.find(p => respBodyLower.includes(p));

  if (imdsHit) {
    findings.push({
      title: 'DETECT: Cloud Metadata in Response (IMDS Leak)',
      detail: `Response contains cloud metadata indicator: "${imdsHit}"\nIMDS data in web responses means the server fetched from 169.254.169.254 or equivalent\nThis is exploitable via DNS rebinding: resolve attacker domain to the target, then rebind to 169.254.169.254\nExtract IAM credentials, instance identity, and network configuration`,
      confidence: 'High',
    });
  }

  // --- Detection 2: TOCTOU timing signals ---
  if (roundtrip > 3000) {
    const urlParamRe = /[?&](url|webhook|callback|fetch|src|endpoint|uri|href|link|target|redirect|proxy|import_url|source_url|feed_url|image_url|avatar_url|dest)=/i;
    const hasUrlParam = urlParamRe.test(query) || urlParamRe.test(`?${query}`);

    if (hasUrlParam) {
      findings.push({
        title: 'DETECT: Slow URL Fetch — TOCTOU DNS Rebinding Candidate',
        detail: `Roundtrip: ${roundtrip}ms with URL-accepting parameter in request\nSlow server-side fetch suggests DNS resolution + HTTP request cycle\nDNS rebinding exploits the time-of-check-to-time-of-use gap: first DNS lookup resolves to allowed IP, second resolves to internal IP\nUse a DNS rebinding service (e.g., rbndr.us, rebind.it) to alternate between external and 169.254.169.254`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 3: URL-accepting parameters in request ---
  const urlParams = [
    'url', 'webhook', 'callback', 'proxy', 'fetch', 'import_url',
    'source_url', 'feed_url', 'image_url', 'avatar_url', 'endpoint',
    'src', 'dest', 'target', 'redirect', 'href', 'link', 'uri',
  ];
  const queryLower = query.toLowerCase();
  const presentUrlParams = urlParams.filter(p => {
    const re = new RegExp(`[?&]${p}=`, 'i');
    return re.test(query) || re.test(`?${query}`);
  });

  if (presentUrlParams.length > 0) {
    findings.push({
      title: 'DETECT: URL-Accepting Parameter — DNS Rebinding Surface',
      detail: `Request contains URL-accepting parameters: ${presentUrlParams.join(', ')}\nQuery: ${query.substring(0, 200)}\nURL parameters that trigger server-side fetches are DNS rebinding targets\nThe server resolves the domain, validates it, then fetches — rebind DNS between validation and fetch to hit internal services`,
      confidence: 'Medium',
    });
  }

  // --- Detection 4: Localhost daemon ports ---
  const localhostPorts = [9222, 9229, 8080, 3000, 3001, 4200, 5000, 8000, 8888];
  if (localhostPorts.includes(port) && code === 200) {
    findings.push({
      title: 'DETECT: Localhost Daemon Port Accessible',
      detail: `Port ${port} returned 200 OK — common local development/debug service port\nPort mapping: 9222=Chrome DevTools, 9229=Node.js inspector, 8080=HTTP proxy, 3000/3001=dev server, 4200=Angular, 5000=Flask, 8000=Django, 8888=Jupyter\nIf accessible externally, DNS rebinding can target these services to: execute code (DevTools), read files (Node inspector), or access internal APIs`,
      confidence: 'Medium',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-dns-rebind:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nPort: ${port}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Use DNS rebinding tools (rbndr.us, singularity) to test TOCTOU exploitation. Check if URL parameters trigger server-side fetches. Verify IMDS access with metadata credential extraction.\nSkill: ~/.claude/skills/dns-rebinding/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
