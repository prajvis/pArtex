# SCM, Config & Archive Disclosure

**ID:** `hunt-scm-disclosure`
**Category:** Information Disclosure
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies exposed version control metadata, configuration files, dependency manifests, backup files, backup archives, shell/deploy scripts, and sensitive OS/server artifacts that should not be publicly accessible. Covers:

- **VCS:** Git (`.git/HEAD`, `.git/config`, `.git/COMMIT_EDITMSG`, `.git/logs/HEAD`, git objects), SVN (`.svn/entries`, `.svn/wc.db`, `.svn/format`, pristine files), Mercurial (`.hg/requires`, `.hg/branch`, `.hg/dirstate`), Bazaar (`.bzr/`)
- **Config files:** `.env` (with variants), `wp-config.php`, `config.php`, `database.yml`, `settings.py`, `application.properties`, `web.config`, `appsettings.json`, `.gitignore`, `.htpasswd`, `.htaccess`, `phpinfo.php`, `server-status`, `server-info`, `elmah.axd`
- **Package manifests:** `composer.json`, `composer.lock`, `package.json`, `Gemfile.lock`, `requirements.txt`
- **CI/Container:** `Dockerfile`, `docker-compose.yml`, `Jenkinsfile`, `.gitlab-ci.yml`, `Makefile`, `Rakefile`, `Gruntfile.js`
- **Backup files:** `.bak`, `.old`, `.orig`, `.backup`, `.copy`, `.tmp`, `.save`, `.swp`, `.sav`, `~`, vim swap files (`.sw[a-p]`)
- **Backup archives:** `backup.zip`, `db.sql`, `site.tar.gz`, timestamped dumps, etc.
- **Shell/deploy scripts:** `deploy.sh`, `install.py`, `setup.bash`, etc.
- **OS artifacts:** `.DS_Store`, `Thumbs.db`
- **Body-based detection:** Git config content served from non-standard paths (path traversal indicator)

See `skills/insecure-source-code-management/`.

## Detection criteria

- Only 200 OK responses
- Request path matches known sensitive file patterns
- Body content validated per type (e.g., Git HEAD must contain `ref: refs/heads/`, SVN wc.db must contain SQLite signature, .env variants checked via regex)
- Config files checked for credential-like patterns (password, secret, key, token, aws_, stripe_)
- Backup files checked for source code signatures (PHP, Java, Python, Ruby, JS)
- Rejects false positives: HTML error pages via content-type and body prefix checks, 404/Not Found in body, minimum content-length thresholds
- Path-independent git config detection catches traversal-served content

## Signal output

- **Titles:** `DETECT: Exposed Git Repository` / `DETECT: Exposed Git Object` / `DETECT: Exposed SVN Repository` / `DETECT: Exposed Mercurial Repository` / `DETECT: Exposed Bazaar Repository` / `DETECT: Exposed .DS_Store File` / `DETECT: Exposed Config File (<name>)` / `DETECT: Backup File Accessible` / `DETECT: Backup Archive Accessible` / `DETECT: Shell Script in Webroot` / `DETECT: Git Config Content in Response`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-scm-disclosure:<host>:<path>:<slug>`

## False positive rate

**Low** -- Content validation ensures the response is not a generic error page. VCS detections verify expected body content or content-type signatures. Config files require minimum content length and absence of 404 markers. Credential detection flags are additive (confidence upgrade), not required.

## Next steps

Download exposed files and check for credentials, API keys, or internal paths. For Git repositories, use git-dumper to attempt full source reconstruction. For .env files, extract database credentials and API keys. For config files, look for hardcoded secrets. For backup archives, download and extract for credential harvesting and source code review.

## Community workflow overlap

None.
