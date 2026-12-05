# File Upload Endpoint Detector

**ID:** `hunt-file-upload-detector`
**Category:** File Handling
**Kind:** Passive
**Colour:** `#3b82f6`

## What it detects

Maps all file upload surfaces passing through the proxy, including multipart form uploads, archive uploads (zip slip surface), two-step upload initialization flows, and file serving endpoints that may allow stored XSS. Flags dangerous filename patterns (null bytes, double extensions, path traversal, IIS semicolon tricks, .htaccess/web.config uploads), Content-Type echo behaviour, missing Content-Disposition on served files, and image/document processor disclosure in error responses. References `skills/upload-insecure-files/` and `skills/zip-slip/`.

## Detection criteria

- `Content-Type: multipart/form-data` requests with `filename=` in Content-Disposition
- Dangerous extensions in uploaded filenames: `.php`, `.aspx`, `.jsp`, `.phtml`, `.phar`, `.war`, `.config`
- Null bytes (`%00`, `\u0000`) in uploaded filenames
- Path traversal (`../`, `..\\`, `%2e%2e`) in uploaded filenames
- Double extensions (`.php.jpg`), IIS semicolon trick (`.aspx;.jpg`), `.htaccess`/`web.config` uploads
- JSON responses containing `url`, `path`, `filename`, `uploaded` fields pointing to executable extensions
- Server echoing client-supplied Content-Type on uploaded file serving
- File serving paths (`/uploads/`, `/files/`, `/media/`) with inline Content-Type (no `attachment` disposition)
- GET requests with `name=`, `filename=`, `contentType=`, `mime=` params (two-step upload flow)
- Archive file uploads (`.zip`, `.tar`, `.jar`, `.war`) indicating zip slip attack surface
- Error responses disclosing image/document processors: ImageMagick, ExifTool, Ghostscript, FFmpeg, LibreOffice, Batik

## Signal output

- **Title:** `DETECT: File Upload Endpoint`, `DETECT: Upload Response Pattern`, `DETECT: Upload Content-Type Echo`, `DETECT: Inline File Serving (XSS Risk)`, `DETECT: Two-Step Upload Initialization`, `DETECT: Archive Upload (Zip Slip Surface)`, `DETECT: Image/Doc Processor Disclosed (<name>)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-file-upload-detector:<host>:<path>:<signal-type>`

## False positive rate

**Low** — Multipart upload detection is structural (Content-Type header presence). Dangerous filename detection may flag legitimate uploads with double extensions in non-executable contexts. Image processor disclosure is only flagged when processor names appear in response body text.

## Next steps

- Test extension validation bypass: alternative extensions (`.php5`, `.phtml`, `.phar`), null bytes, double extensions
- Test filename path traversal to write outside upload directory
- For archive uploads: craft ZIP/TAR with `../` entries for zip slip testing
- For processor disclosures: test processor-specific exploits (ImageTragick, ExifTool DjVu eval, Ghostscript PostScript RCE)
- For inline file serving: upload HTML/SVG with JavaScript for stored XSS
- Check Content-Disposition headers on all file download endpoints

## Community workflow overlap

None — no community workflows cover file upload detection.
