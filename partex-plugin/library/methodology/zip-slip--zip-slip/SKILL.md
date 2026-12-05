---
name: zip-slip
description: "Test Zip Slip — archives w/ traversal names or symlinks overwrite files outside extraction dir → RCE via web shell, WAR auto-deploy, cron. Use when uploads accept archives (ZIP, TAR, JAR, WAR, CPIO, APK, H5P), server-side extraction (plugins, backup, deploy)."
tags: [worker]
---

# Zip Slip

Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..

Zip Slip is directory traversal vuln in archive extraction routines where entry filenames containing `../` (or `..\` on Windows) sequences cause files written outside intended extraction directory. Successful exploitation achieves arbitrary file write, chains to RCE via web shell placement, WAR auto-deployment, cron overwrite, or config file manipulation. Related variants include symlink-based LFI and chained XXE+ZipSlip attacks.

## Reconnaissance & Detection

- File upload endpoints accepting archive formats: ZIP, TAR, TAR.GZ, JAR, WAR, CPIO, APK, H5P, or custom formats built on ZIP (check with `file` or `unzip -l`)
- Archive extracted server-side: confirmed by observing file availability post-upload, or by error messages disclosing extraction paths
- App discloses extract directory in error responses or redirect URLs — enables precise traversal depth targeting
- Tech stack: Java apps (insecure XML + ZIP defaults), PHP on Windows (backslash bypass), Python apps using `tarfile.extract()`
- Plugin/extension/template/component import features in CMS, artifact repositories, dev tools
- Backup/restore, bulk import, deployment endpoints
- Custom file format uploads that are ZIP-based with embedded XML manifests

## Caido HTTPQL Presets

Pre-imported preset aliases surface this skill's attack surface, detection signals, and exploitability markers in Caido HTTP history. See [references/caido-httpql-presets.md](references/caido-httpql-presets.md) for alias inventory. Query with `preset:"<alias>"` in Caido HTTPQL panel.

## Exploitation Decision Tree

| Observation / Indicator | Technique | Reference |
|------------------------|-----------|-----------|
| Archive upload endpoint; server extracts contents | Basic Zip Slip — write file via `../` traversal | [zip-slip-overview.md](references/zip-slip-overview.md) |
| PHP application on Windows; regex validation present | Backslash traversal bypass for Unix-only regex validation | [php-ziparchive-windows-backslash-traversal.md](references/php-ziparchive-windows-backslash-traversal.md) |
| `../` blocked; Windows server | Try `..\` backslash or `....//` double-traversal bypass | [php-ziparchive-windows-backslash-traversal.md](references/php-ziparchive-windows-backslash-traversal.md) |
| ZIP upload; server serves extracted files; symlinks not stripped | ZIP symlink → arbitrary local file read via extraction | [zip-symlink-local-file-read.md](references/zip-symlink-local-file-read.md) |
| Java application; archive with XML manifest; XXE possible | Chain XXE (filesystem recon) + ZipSlip (web shell placement) | [xxe-zipslip-webshell-chain.md](references/xxe-zipslip-webshell-chain.md) |
| Python app uses `tarfile.extract()` or `extractall()` | Python tarfile path traversal (CVE-2007-4559) | [python-tarfile-path-traversal.md](references/python-tarfile-path-traversal.md) |
| Package repository with "External Dependency Rewrite"; Tomcat backend | ZipSlip in tar.gz → WAR drop → Tomcat auto-deployment RCE | [zipslip-tar-war-autodeployment-rce.md](references/zipslip-tar-war-autodeployment-rce.md) |
| Desktop application with archive/template/component import | ZipSlip → arbitrary file write → DLL hijack / startup persistence | [zipslip-desktop-app-archive-import-lpe.md](references/zipslip-desktop-app-archive-import-lpe.md) |
| Java EE servlet accepts uuencoded uploads; WAF URL whitelist blocks new paths | ZipSlip via uuencode + overwrite existing whitelisted CGI script | [zipslip-uuencoded-upload-whitelist-bypass-rce.md](references/zipslip-uuencoded-upload-whitelist-bypass-rce.md) |
| Project import fails mid-operation; error leaks temp path; template API appends fixed extension to input | Symlink persistence + forced-extension traversal LFI chain | [symlink-persistence-forced-extension-traversal-lfi-chain.md](references/symlink-persistence-forced-extension-traversal-lfi-chain.md) |

## Methodology

1. **Identify archive upload surfaces** — Find endpoints accepting ZIP, TAR, JAR, WAR, APK, or custom archive-based formats. Check plugin/extension installers, import features, backup/restore, deployment endpoints.
2. **Confirm server-side extraction** — Upload benign archive and observe whether extracted content becomes accessible. Look for error messages disclosing extraction paths or web root directories.
3. **Fingerprint stack** — Determine OS (Windows vs Linux), language (Java/PHP/Python), server software (Tomcat, WebLogic, Apache). Select technique from Decision Tree above.
4. **Test basic traversal with canary** — Use `slipit` to create archive with harmless file at traversal path. Verify file lands outside extraction directory before deploying shell. See [zip-slip-overview.md](references/zip-slip-overview.md).
5. **Try symlink variant if traversal blocked** — Create ZIP with embedded symlink (`zip --symlinks`) pointing to sensitive file. Check if server returns symlink target's contents in response.
6. **Chain with XXE if XML manifest present** — Use XXE to enumerate filesystem paths and locate writable web-accessible directories before crafting ZipSlip payload. See [xxe-zipslip-webshell-chain.md](references/xxe-zipslip-webshell-chain.md).
7. **Exploit and demonstrate impact** — Place web shell, overwrite cron job, drop WAR file, or overwrite config with attacker-controlled credentials. Follow CONFIRM → EXPLOIT → POC as documented in each reference.
8. **Document PoC** — Record: archive format used, traversal path, target file overwritten, `slipit` command, evidence of impact (shell response, extracted file contents, process output).

> **Adapt to context.** Methodology is preferred starting framework, not rigid checklist. If you have target-specific knowledge — architecture, framework, observed behaviour, prior findings — use that context to re-prioritise, skip irrelevant steps, or modify techniques. If documented techniques and references yield no results, step back and reason about target: what is its specific tech stack, what unusual behaviours have you observed, what untested attack variations could apply to this vuln class? Generate and test those hypotheses before concluding.

## Technique Reference Index

### Core Technique Guides

| Reference | Covers |
|-----------|--------|
| [zip-slip-overview.md](references/zip-slip-overview.md) | Archive structure, slipit usage, symlink variant, vulnerable libraries |
| [php-ziparchive-windows-backslash-traversal.md](references/php-ziparchive-windows-backslash-traversal.md) | Windows backslash bypass for Unix-only path validation in PHP ZipArchive |
| [zip-symlink-local-file-read.md](references/zip-symlink-local-file-read.md) | ZIP symlink embedded in archive → arbitrary LFI via extraction |
| [python-tarfile-path-traversal.md](references/python-tarfile-path-traversal.md) | CVE-2007-4559: Python stdlib tarfile path traversal, detection with Creosote |
| [xxe-zipslip-webshell-chain.md](references/xxe-zipslip-webshell-chain.md) | XXE filesystem recon + ZipSlip web shell placement chain (Java) |

### Platform-Specific Exploitation

| Reference | Covers |
|-----------|--------|
| [zipslip-tar-war-autodeployment-rce.md](references/zipslip-tar-war-autodeployment-rce.md) | Tar.gz ZipSlip → WAR drop into Tomcat webapps → auto-deploy RCE; SSRF chain for cloud |
| [zipslip-desktop-app-archive-import-lpe.md](references/zipslip-desktop-app-archive-import-lpe.md) | Desktop app archive import → arbitrary file write → DLL hijack / startup persistence |
| [zipslip-uuencoded-upload-whitelist-bypass-rce.md](references/zipslip-uuencoded-upload-whitelist-bypass-rce.md) | Uuencoded upload ZipSlip + WAF whitelist bypass via CGI script overwrite (CVE-2022-21587) |

### Advanced Chains

| Reference | Covers |
|-----------|--------|
| [symlink-persistence-forced-extension-traversal-lfi-chain.md](references/symlink-persistence-forced-extension-traversal-lfi-chain.md) | Failed import symlink persistence + forced-extension traversal API chaining (P2 → P1) |

## Resources

- **slipit** — creates malicious ZIP/JAR/APK/WAR archives with path traversal entry names: `slipit archive.zip file.php --depth 6 --prefix "../../"`; for JAR: `slipit archive.jar file.php --depth 6`; install: `pip3 install slipit`
