# Zip Slip Surface

**ID:** `hunt-zip-slip-surface`
**Category:** File Handling
**Kind:** Passive
**Colour:** `#f59e0b`

## What it detects

Identifies endpoints and responses that indicate zip slip attack surface, where server-side archive extraction may be vulnerable to path traversal via crafted archive entries. The workflow flags archive upload endpoints, plugin/import paths that commonly accept archives, extraction error disclosures that confirm server-side processing, archive uploads containing traversal sequences, and successful archive extraction confirmations.

## Detection criteria

- Multipart form-data uploads with archive file extensions (`.zip`, `.tar`, `.tar.gz`, `.tgz`, `.jar`, `.war`, `.apk`, `.7z`, `.rar`)
- POST/PUT requests to plugin/import paths matching `/import`, `/upload`, `/install`, `/deploy`, `/restore`, `/backup`, `/plugin`, `/extension`, `/theme`, `/component`, `/template`, `/package`, `/module`, `/addon`, `/bundle`, `/firmware`, `/update`
- Response body containing archive extraction indicators: `extract`, `unzip`, `inflate`, `decompress`, `ZipArchive`, `tarfile`, `ZipInputStream`, `extraction failed`, `Archive::Zip`, `Archive::Tar`, or runtime errors referencing zip/tar
- Archive uploads containing path traversal sequences: `../`, `..\`, `%2e%2e%2f`, `%2e%2e%5c`, or `%2e%2e/`
- Archive uploads returning 2xx status with success indicators: `success`, `extracted`, `uploaded`, `completed`, `processed`, `installed`, `imported`, `deployed`

## Signal output

- **Title:** `DETECT: Archive Upload Endpoint`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-zip-slip-surface:<host>:<path>:<slug>`

## False positive rate

Low

## Next steps

- Upload a crafted archive containing entries with `../` path traversal to test if files are written outside the extraction directory
- Test plugin/import endpoints with archive files even if they do not explicitly advertise archive support
- Review extraction error messages for library details that inform payload construction
- For confirmed extraction endpoints, test with entries like `../../etc/cron.d/shell` to verify write-outside-directory
