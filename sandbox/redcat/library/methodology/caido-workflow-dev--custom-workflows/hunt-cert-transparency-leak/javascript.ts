/**
 * OpenHunt Detection: Certificate Transparency Leak
 * ID: hunt-cert-transparency-leak
 * Category: Information Disclosure
 * Colour: #3b82f6
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/subdomain-takeover/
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
  const respBody = response.getBody()?.toText() ?? '';

  const findings = [];

  // Detection 1: CN= (Common Name) patterns revealing subdomains
  const cnMatches = respBody.match(/CN=([a-zA-Z0-9*._-]+\.[a-zA-Z]{2,})/g);
  if (cnMatches) {
    const domains = cnMatches.map(m => m.replace('CN=', '')).filter(d => d !== host);
    const uniqueDomains = [...new Set(domains)];
    if (uniqueDomains.length > 0) {
      findings.push({
        title: 'DETECT: Certificate CN Leaks Domain Names',
        detail: `Certificate Common Name (CN) entries found in response body:\n${uniqueDomains.slice(0, 10).join(', ')}\nThese reveal internal or related subdomains via certificate error pages or debug output.`,
        confidence: 'Medium',
      });
    }
  }

  // Detection 2: subjectAltName / DNS: entries
  const dnsMatches = respBody.match(/DNS:([a-zA-Z0-9*._-]+\.[a-zA-Z]{2,})/g);
  if (dnsMatches) {
    const domains = dnsMatches.map(m => m.replace('DNS:', '')).filter(d => d !== host);
    const uniqueDomains = [...new Set(domains)];
    if (uniqueDomains.length > 0) {
      findings.push({
        title: 'DETECT: Certificate SAN Leaks Subdomains',
        detail: `Subject Alternative Name (SAN) DNS entries found:\n${uniqueDomains.slice(0, 10).join(', ')}\nSAN entries in error pages reveal the full list of domains covered by the certificate.`,
        confidence: 'High',
      });
    }
  }

  // Detection 3: SSL/TLS certificate error pages revealing domain mismatch
  const certErrorPatterns = [
    /certificate.*mismatch/i,
    /ssl_error_bad_cert_domain/i,
    /ERR_CERT_COMMON_NAME_INVALID/i,
    /certificate.*does not match/i,
    /subject.*alternative.*name/i,
  ];
  for (const pattern of certErrorPatterns) {
    if (pattern.test(respBody)) {
      // Extract any domains mentioned near the error
      const nearbyDomains = respBody.match(/[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}/g) || [];
      const otherDomains = [...new Set(nearbyDomains.filter(d => d !== host))];
      findings.push({
        title: 'DETECT: Certificate Error Reveals Domain Info',
        detail: `Certificate error pattern detected: ${pattern.source}\n${otherDomains.length > 0 ? 'Domains found: ' + otherDomains.slice(0, 5).join(', ') : 'Check response for internal domain references.'}`,
        confidence: 'Medium',
      });
      break;
    }
  }

  // Detection 4: Alt-Svc header referencing alternative domains
  const altSvc = respHeaders['alt-svc']?.[0] ?? '';
  if (altSvc) {
    const altDomains = altSvc.match(/[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}/g) || [];
    const otherDomains = [...new Set(altDomains.filter(d => d !== host))];
    if (otherDomains.length > 0) {
      findings.push({
        title: 'DETECT: Alt-Svc Header Reveals Alternative Domains',
        detail: `Alt-Svc header: ${altSvc}\nAlternative domains referenced: ${otherDomains.join(', ')}`,
        confidence: 'Low',
      });
    }
  }

  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-cert-transparency:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Use discovered subdomains for scope expansion. Check certificate transparency logs (crt.sh) for additional entries. Test subdomain takeover on discovered domains.\nSkill: ~/.claude/skills/subdomain-takeover/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
