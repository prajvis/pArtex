# Zip Slip Overview

## What is Zip Slip?

Directory traversal vulnerability exploited through archive file extraction. Attackers craft archives (ZIP, TAR, JAR, WAR, CPIO, APK, RAR, 7z) containing files with path traversal filenames (e.g., `../../shell.php`). Vulnerable app extracts without validating entry paths → files written outside intended directory — overwriting executables, config files, or deploying web shells → RCE.

## Attack Surface

- File upload functionality accepting archive files
- Automated deployment pipelines extracting uploaded archives
- Package managers and plugin installers
- Backup/restore functionality
- Any application using archive extraction libraries without path validation

## Key Techniques

### Malicious Archive Structure

```
malicious.zip
  ├── ../../../../etc/passwd
  ├── ../../../../usr/local/bin/malicious_script.sh
```

### Creating Malicious Archives with slipit

```bash
slipit shell.zip shell.php --depth 15 --prefix "var/www/html/"
# install: pip3 install slipit
```

Parameters:
- `shell.zip` — output archive filename
- `shell.php` — file to embed with traversal path
- `--depth 15` — number of `../` traversal steps
- `--prefix "var/www/html/"` — path suffix appended after traversal

For JAR archives: `slipit archive.jar shell.jsp --depth 6`

### Symbolic Link Attack

```bash
ln -s ../../../index.php symindex.txt
zip --symlinks test.zip symindex.txt
```

## Tools

| Tool | Description |
|------|-------------|
| [usdAG/slipit](https://github.com/usdAG/slipit) | Create ZIP/JAR/APK/WAR archives with path traversal filenames; install: `pip3 install slipit` |

## Detection Methodology

1. Identify file upload endpoints accepting archive files
2. Upload ZIP with path traversal entries (e.g., `../../../tmp/test.txt`)
3. Check if file was written outside extraction directory
4. Test with symlink-containing archives
5. Test multiple archive formats (ZIP, TAR, JAR, WAR)
6. Check for affected libraries: see [snyk/zip-slip-vulnerability](https://github.com/snyk/zip-slip-vulnerability)

## Remediation

- Validate archive entry paths before extraction — reject entries containing `..`
- Resolve canonical path and verify it falls within intended extraction directory
- Use secure extraction libraries that handle path validation
- Run extraction with minimal filesystem permissions
- Keep archive-handling libraries updated

## References

- [Zip Slip Vulnerability - Snyk - April 15, 2018](https://snyk.io/research/zip-slip-vulnerability)
- [Zip Slip - Snyk - June 5, 2018](https://github.com/snyk/zip-slip-vulnerability)
