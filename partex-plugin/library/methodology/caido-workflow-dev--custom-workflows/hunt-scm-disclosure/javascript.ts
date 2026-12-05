/**
 * OpenHunt Detection: SCM, Config & Archive File Disclosure
 * ID: hunt-scm-disclosure
 * Category: Information Disclosure
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/insecure-source-code-management/
 * Community overlap: none
 *
 * Detects exposed version control metadata (Git, SVN, Mercurial, Bazaar),
 * configuration files, environment files, dependency manifests, backup files,
 * backup archives, shell/deploy scripts, and sensitive OS/server artifacts.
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
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());

  if (code !== 200) return;

  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const contentLength = parseInt(respHeaders['content-length']?.[0] ?? '0', 10);
  const body = response.getBody()?.toText() ?? '';

  if (body.length > 500000) return;

  // Reject if clearly an HTML error page
  const bodyTrimmed = body.trimStart();
  const looksHtml = contentType.includes('text/html')
    || bodyTrimmed.startsWith('<!DOCTYPE') || bodyTrimmed.startsWith('<!doctype')
    || bodyTrimmed.startsWith('<html') || bodyTrimmed.startsWith('<HTML');

  const pathLower = path.toLowerCase();
  const findings = [];

  // --- Git ---
  const gitPaths = {
    '/.git/HEAD': /^ref: refs\/heads\//m,
    '/.git/config': /\[core\]/m,
    '/.git/COMMIT_EDITMSG': null, // Any content on 200 is a finding
    '/.git/logs/HEAD': /^[0-9a-f]{40}\s+[0-9a-f]{40}/m,
  };

  for (const [gitPath, pattern] of Object.entries(gitPaths)) {
    if (path === gitPath || path.endsWith(gitPath)) {
      if (!pattern || pattern.test(body)) {
        findings.push({
          title: 'DETECT: Exposed Git Repository',
          detail: `Git file accessible: ${path}\nContent confirms git repository\nUse git-dumper or manual object enumeration to extract full source code`,
          confidence: 'High',
        });
        break;
      }
    }
  }

  // Git objects
  if (/\/.git\/objects\/[0-9a-f]{2}\/[0-9a-f]{38}$/.test(path)) {
    findings.push({
      title: 'DETECT: Exposed Git Object',
      detail: `Git object accessible: ${path}\nRepository objects can be enumerated to reconstruct source`,
      confidence: 'High',
    });
  }

  // --- SVN ---
  if (/\/.svn\/(wc\.db|entries|format)$/.test(path)) {
    const isSvn = path.includes('wc.db')
      ? body.includes('SQLite') || contentType.includes('application/x-sqlite') || contentLength > 1000
      : true;
    if (isSvn) {
      findings.push({
        title: 'DETECT: Exposed SVN Repository',
        detail: `SVN file accessible: ${path}\nUse svn-extractor to dump repository contents`,
        confidence: 'High',
      });
    }
  }

  // SVN pristine files
  if (/\/.svn\/pristine\/[0-9a-f]{2}\/[0-9a-f]+\.svn-base$/.test(path)) {
    findings.push({
      title: 'DETECT: Exposed SVN Pristine File',
      detail: `SVN pristine object accessible: ${path}`,
      confidence: 'High',
    });
  }

  // --- Mercurial ---
  if (/\/.hg\/(requires|branch|dirstate)$/.test(path)) {
    const hgConfirm = /revlogv1|store|fncache|dotencode|default/m;
    if (hgConfirm.test(body) || path.endsWith('/branch')) {
      findings.push({
        title: 'DETECT: Exposed Mercurial Repository',
        detail: `Mercurial file accessible: ${path}\nUse hg-dumper to extract repository contents`,
        confidence: 'High',
      });
    }
  }

  // --- Bazaar ---
  if (/\/.bzr\/(README|branch\/format|branch\/last-revision|repository\/pack-names)$/.test(path)) {
    findings.push({
      title: 'DETECT: Exposed Bazaar Repository',
      detail: `Bazaar file accessible: ${path}\nUse bzr-dumper to extract repository contents`,
      confidence: 'High',
    });
  }

  // --- .DS_Store ---
  if (/\/.DS_Store$/.test(path) && contentLength > 0) {
    findings.push({
      title: 'DETECT: Exposed .DS_Store File',
      detail: `.DS_Store file accessible: ${path}\nParse to enumerate directory contents (file/folder names)`,
      confidence: 'Medium',
    });
  }

  // --- Configuration files ---
  const configFiles = [
    { re: /^\/.env(\.local|\.production|\.staging|\.development|\.backup|\.old)?$/i, name: '.env file' },
    { re: /^\/config\.php$/i, name: 'config.php' },
    { re: /^\/wp-config\.php$/i, name: 'wp-config.php' },
    { re: /^\/database\.yml$/i, name: 'database.yml' },
    { re: /^\/settings\.py$/i, name: 'settings.py' },
    { re: /^\/application\.properties$/i, name: 'application.properties' },
    { re: /^\/web\.config$/i, name: 'web.config' },
    { re: /^\/appsettings\.json$/i, name: 'appsettings.json' },
    { re: /^\/appsettings\.Development\.json$/i, name: 'appsettings.Development.json' },
    { re: /^\/.gitignore$/i, name: '.gitignore (info disclosure)' },
    { re: /^\/composer\.json$/i, name: 'composer.json' },
    { re: /^\/composer\.lock$/i, name: 'composer.lock' },
    { re: /^\/package\.json$/i, name: 'package.json' },
    { re: /^\/Gemfile\.lock$/i, name: 'Gemfile.lock' },
    { re: /^\/requirements\.txt$/i, name: 'requirements.txt' },
    { re: /^\/Dockerfile$/i, name: 'Dockerfile' },
    { re: /^\/docker-compose\.ya?ml$/i, name: 'docker-compose.yml' },
    { re: /^\/Makefile$/i, name: 'Makefile' },
    { re: /^\/.htpasswd$/i, name: '.htpasswd' },
    { re: /^\/.htaccess$/i, name: '.htaccess' },
    { re: /^\/Gruntfile\.js$/i, name: 'Gruntfile.js' },
    { re: /^\/Rakefile$/i, name: 'Rakefile' },
    { re: /^\/Jenkinsfile$/i, name: 'Jenkinsfile' },
    { re: /^\/.gitlab-ci\.yml$/i, name: '.gitlab-ci.yml' },
    { re: /^\/phpinfo\.php$/i, name: 'phpinfo.php' },
    { re: /^\/server-status$/i, name: 'Apache server-status' },
    { re: /^\/server-info$/i, name: 'Apache server-info' },
    { re: /^\/elmah\.axd$/i, name: 'ELMAH error log' },
    { re: /^\/Thumbs\.db$/i, name: 'Thumbs.db' },
  ];

  for (const { re, name } of configFiles) {
    if (re.test(path)) {
      const isReal = contentLength > 10 && !body.includes('404') && !body.includes('Not Found');
      if (isReal) {
        const hasSecrets = /password|secret|key|token|credential|api_key|aws_|stripe_/i.test(body);
        findings.push({
          title: `DETECT: Exposed Config File (${name})`,
          detail: `Configuration file accessible: ${path}\nContent-Length: ${contentLength}\n${hasSecrets ? 'CONTAINS CREDENTIAL-LIKE PATTERNS — review immediately' : 'Review for sensitive information'}`,
          confidence: hasSecrets ? 'High' : 'Medium',
        });
        break;
      }
    }
  }

  // --- Backup files ---
  const backupExts = /\.(bak|old|orig|backup|copy|tmp|save|swp|sav)$/i;
  const backupTilde = /~$/;
  const vimSwap = /\.sw[a-p]$/;
  if (backupExts.test(path) || backupTilde.test(path) || vimSwap.test(path)) {
    const hasSource = /<\?php|<\?=|<%@|import\s+java|require\s+['"]|from\s+\w+\s+import|def\s+\w+\(|function\s+\w+\(/.test(body);
    if (contentLength > 50) {
      findings.push({
        title: 'DETECT: Backup File Accessible',
        detail: `Backup file accessible: ${path}\nContent-Length: ${contentLength}\n${hasSource ? 'Contains source code — review for hardcoded secrets' : 'Review file contents'}`,
        confidence: hasSource ? 'High' : 'Medium',
      });
    }
  }

  // --- Backup archives ---
  const archivePatterns = /^\/(backup|site|web|www|app|source|src|htdocs|public_html|public|db|database|dump|export|data)\.(zip|tar\.gz|tgz|tar|sql|sql\.gz|rar|7z)$/i;
  const timestampArchive = /^\/(backup|dump|export|db)[_-]\d{4,}\.?(zip|tar\.gz|sql|rar)?$/i;
  if (archivePatterns.test(path) || timestampArchive.test(path)) {
    if (contentLength > 1000) {
      findings.push({
        title: 'DETECT: Backup Archive Accessible',
        detail: `Backup archive accessible: ${path}\nContent-Length: ${contentLength} bytes\nMay contain full source code, database dumps, or credentials`,
        confidence: 'High',
      });
    }
  }

  // --- Shell/deploy scripts in webroot ---
  const shellScripts = /^\/(install|deploy|setup|configure|bootstrap|init|entrypoint|docker-entrypoint|build|release|start|run)\.(sh|bash|py)$/i;
  if (shellScripts.test(path)) {
    const hasCredentials = /(password|secret|key|token|mysql|postgres|redis).*=/i.test(body);
    if (contentLength > 20) {
      findings.push({
        title: 'DETECT: Shell Script in Webroot',
        detail: `Deployment/build script accessible: ${path}\n${hasCredentials ? 'Script contains credential-like patterns' : 'Review for deployment info and hardcoded values'}`,
        confidence: hasCredentials ? 'High' : 'Medium',
      });
    }
  }

  // --- Git config content in response (path-independent) ---
  if (!findings.length && code === 200) {
    if (/\[remote "origin"\][\s\S]{0,200}url\s*=\s*/m.test(body) && /\[core\]/m.test(body)) {
      findings.push({
        title: 'DETECT: Git Config Content in Response',
        detail: `Response body contains git config structure [core] + [remote "origin"]\nPath: ${path}\nMay indicate path traversal to .git/config`,
        confidence: 'High',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-scm-disclosure:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Download exposed files and check for credentials, source code, or internal paths. For Git, attempt full repo reconstruction with git-dumper.\nSkill: ~/.claude/skills/insecure-source-code-management/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
