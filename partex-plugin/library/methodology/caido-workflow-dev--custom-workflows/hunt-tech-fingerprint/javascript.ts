/**
 * OpenHunt Detection: Technology Fingerprint
 * ID: hunt-tech-fingerprint
 * Category: Information Disclosure
 * Colour: #22c55e
 * Dedup: per-host
 * Skill refs: ~/.claude/skills/sql-injection/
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

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const host = request.getHost();
  const path = request.getPath();
  const respHeaders = lowerHeaders(response.getHeaders());
  const body = response.getBody()?.toText() ?? '';

  const techs = [];

  // --- Server header ---
  const server = respHeaders['server']?.[0] ?? '';
  const serverMap = [
    'Apache', 'nginx', 'IIS', 'Tomcat', 'Jetty', 'WildFly',
    'Kestrel', 'Caddy', 'Gunicorn', 'uWSGI', 'Werkzeug', 'WEBrick',
  ];
  for (const s of serverMap) {
    if (server.toLowerCase().includes(s.toLowerCase())) {
      techs.push({
        tech: `Server: ${s}`,
        slug: `server-${s.toLowerCase()}`,
        detail: `Server header: ${server}`,
      });
    }
  }

  // --- X-Powered-By ---
  const poweredBy = respHeaders['x-powered-by']?.[0] ?? '';
  const poweredByMap = [
    'PHP', 'Express', 'ASP.NET', 'Laravel', 'Django', 'Flask', 'Spring', 'Next.js',
  ];
  for (const p of poweredByMap) {
    if (poweredBy.toLowerCase().includes(p.toLowerCase())) {
      techs.push({
        tech: `X-Powered-By: ${p}`,
        slug: `powered-${p.toLowerCase().replace(/[^a-z0-9]/g, '')}`,
        detail: `X-Powered-By: ${poweredBy}`,
      });
    }
  }

  // --- X-AspNet-Version / X-AspNetMvc-Version ---
  const aspnetVer = respHeaders['x-aspnet-version']?.[0];
  if (aspnetVer) {
    techs.push({
      tech: `ASP.NET ${aspnetVer}`,
      slug: 'aspnet-version',
      detail: `X-AspNet-Version: ${aspnetVer}`,
    });
  }
  const mvcVer = respHeaders['x-aspnetmvc-version']?.[0];
  if (mvcVer) {
    techs.push({
      tech: `ASP.NET MVC ${mvcVer}`,
      slug: 'aspnetmvc-version',
      detail: `X-AspNetMvc-Version: ${mvcVer}`,
    });
  }

  // --- X-Generator ---
  const generator = respHeaders['x-generator']?.[0] ?? '';
  const generatorMap = ['WordPress', 'Drupal', 'Joomla', 'Ghost', 'Hugo', 'Jekyll'];
  for (const g of generatorMap) {
    if (generator.toLowerCase().includes(g.toLowerCase())) {
      techs.push({
        tech: `Generator: ${g}`,
        slug: `gen-${g.toLowerCase()}`,
        detail: `X-Generator: ${generator}`,
      });
    }
  }

  // --- Framework cookies ---
  const setCookies = respHeaders['set-cookie'] ?? [];
  const cookieJoined = setCookies.join(' ').toLowerCase();
  const cookieMap = [
    ['phpsessid', 'PHP'],
    ['jsessionid', 'Java'],
    ['asp.net_sessionid', 'ASP.NET'],
    ['rack.session', 'Ruby'],
    ['connect.sid', 'Express'],
    ['laravel_session', 'Laravel'],
    ['csrftoken', 'Django'],
    ['_rails_session', 'Rails'],
  ];
  for (const [cookie, tech] of cookieMap) {
    if (cookieJoined.includes(cookie)) {
      techs.push({
        tech: `Cookie: ${tech}`,
        slug: `cookie-${tech.toLowerCase().replace(/[^a-z0-9]/g, '')}`,
        detail: `Set-Cookie contains "${cookie}" indicating ${tech}`,
      });
    }
  }

  // --- HTML meta generator ---
  const metaMatch = body.match(/<meta\s+name=["']generator["']\s+content=["']([^"']+)["']/i);
  if (metaMatch) {
    const metaGen = metaMatch[1];
    techs.push({
      tech: `Meta Generator: ${metaGen}`,
      slug: `meta-${metaGen.toLowerCase().replace(/[^a-z0-9]/g, '').substring(0, 20)}`,
      detail: `<meta name="generator" content="${metaGen}">`,
    });
  }

  // --- GraphQL ---
  if (body.includes('<title>GraphiQL</title>') || body.includes('GraphQL Playground')) {
    techs.push({
      tech: 'GraphQL IDE',
      slug: 'graphql-ide',
      detail: body.includes('GraphiQL') ? 'GraphiQL interface detected' : 'GraphQL Playground detected',
    });
  }

  // --- Create findings (one per technology, dedup per host) ---
  for (const t of techs) {
    const dedupeKey = `detect:hunt-tech-fingerprint:${host}:${t.slug}`;

    await sdk.findings.create({
      title: `DETECT: Technology Identified — ${t.tech}`,
      description: `Host: ${host}\nPath: ${path}\nConfidence: Medium\n${t.detail}\nTechnology fingerprinting enables targeted CVE exploitation and attack surface mapping\nNext step: Cross-reference detected version with known CVEs. Use technology-specific testing techniques.\nSkill: ~/.claude/skills/sql-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
