# Object Store Backend Traversal Caveat (S3 / GCS / Azure Blob)

## Overview

Object stores use FLAT NAMESPACES. Keys are opaque strings. `.` and `..` carry NO path semantics — literal key characters. `../`, `..\`, `%2e%2e%2f` sequences in object key = literal bytes in lookup, NOT parent-directory resolution.

Result: presigned URL or proxied request with `../` traversal sequences against S3/GCS/Azure Blob backend returns `404 NoSuchKey` (or equivalent `BlobNotFound`/`NoSuchObject`) regardless of IAM scope or tenant boundary. NO cross-tenant data exposure occurs from key-level `../`.

**False-positive class.** OpenHunt F2 incident: specialist tested `fileKey=../../../companies/<other-tenant>/...` against `/api/admin/tripInvitations/report/download` (S3-backed) → got 404 → flagged as "filtered" rather than "object store rejects traversal as literal key." Verdict reversed at director stage.

---

## Pre-Flight Check (MANDATORY before claiming traversal on file-serving endpoint)

Before reporting traversal against any file-download/upload endpoint, verify backend storage layer:

### 1. Backend fingerprint signals

| Signal | Backend |
|--------|---------|
| Response header `Server: AmazonS3` | S3 |
| Response header `x-amz-request-id`, `x-amz-id-2` | S3 |
| Response header `x-goog-generation`, `x-goog-stored-content-encoding` | GCS |
| Response header `x-ms-request-id`, `x-ms-blob-type` | Azure Blob |
| Redirect to `*.s3.amazonaws.com`, `*.s3.<region>.amazonaws.com` | S3 presigned |
| Redirect to `storage.googleapis.com` | GCS signed URL |
| Redirect to `*.blob.core.windows.net` | Azure Blob SAS |
| Error body `<Code>NoSuchKey</Code>` | S3 |
| Error body `<Code>NoSuchBucket</Code>` | S3 |
| Error JSON `{"error":"storage/object-not-found"}` | GCS / Firebase |
| Error XML `<Code>BlobNotFound</Code>` | Azure Blob |

### 2. Verify with non-normalizing client

cURL preserves `..` unmodified. Confirm raw bytes reach server:

```bash
ccurl recon HEAD 'https://target.example.com/api/files/download?fileKey=../../../etc/passwd' --path-as-is
```

`--path-as-is` = cURL does NOT resolve dot-segments client-side (RFC3986 normalization). Send literal `../` over wire.

If response = 404 with object-store error code → traversal NOT exploitable at object-store layer. STOP — false positive.

### 3. Determine resolver location

Two scenarios distinguish exploit vs false-positive:

| Scenario | Verdict |
|----------|---------|
| Server constructs S3 key string-concat style: `key = "tenants/" + tenant + "/" + fileKey` then `s3.getObject(key)` | NOT EXPLOITABLE. S3 stores literal key `tenants/A/../../../tenants/B/secret.pdf` → 404 |
| Server resolves `..` SERVER-SIDE before object-store call (e.g. `path.normalize(fileKey)` in Node, `os.path.normpath()` in Python, `Paths.get(fileKey).normalize()` in Java) | POTENTIALLY EXPLOITABLE. Normalization removes `..` before construct → can cross tenant prefix |
| Backend is Linux filesystem behind reverse proxy (Nginx static, Apache, Tomcat) | EXPLOITABLE. Standard traversal applies |
| Backend is hybrid: object store for blobs + filesystem for templates/configs | EXPLOITABLE on filesystem path; NOT on object store. Test each endpoint independently |

### 4. Confirm via diagnostic probes

Test for server-side normalization:

```bash
# Baseline — known-valid key
ccurl recon GET 'https://api.example.com/files/download?key=valid-report.pdf' --path-as-is

# Probe A — literal `../` in key (no encoding)
ccurl recon GET 'https://api.example.com/files/download?key=../valid-report.pdf' --path-as-is

# Probe B — URL-encoded `..%2F`
ccurl recon GET 'https://api.example.com/files/download?key=..%2Fvalid-report.pdf' --path-as-is

# Probe C — same-prefix traversal back to self
ccurl recon GET 'https://api.example.com/files/download?key=tenants/A/../A/valid-report.pdf' --path-as-is
```

Interpretation:

| A result | B result | C result | Verdict |
|----------|----------|----------|---------|
| 404 NoSuchKey | 404 NoSuchKey | 404 NoSuchKey | Pure object-store concat — NOT vulnerable |
| 404 NoSuchKey | 200 valid file | 200 valid file | URL decoder normalizes — test cross-tenant variant |
| 200 valid file | 200 valid file | 200 valid file | Server-side normalization — TEST cross-tenant payload |
| 404 | 404 | 200 valid file | Partial normalization — test edge cases |

---

## Exploitable Variants (when object store fronts a resolver)

### Server-side normalization before key construction

Node.js example:

```js
app.get('/files/download', (req, res) => {
  const userKey = req.query.key;
  const normalized = path.normalize(userKey);  // resolves ../ HERE
  const fullKey = `tenants/${req.user.tenant}/${normalized}`;
  s3.getObject({ Bucket: BUCKET, Key: fullKey }, ...);
});
```

Payload `key=../../other-tenant/secret.pdf` → `path.normalize` → `../../other-tenant/secret.pdf` → concat → `tenants/A/../../other-tenant/secret.pdf` → STILL passed to S3 literally? Depends. If `path.normalize` runs AGAIN on full key before send → resolves to `other-tenant/secret.pdf` → cross-tenant read.

### Presigned URL generator with traversal in input

Backend generates presigned URL from user-controlled path → URL includes `?X-Amz-Signature=...` for literal traversal key → S3 rejects 404. BUT if URL generator normalizes path first → signed URL targets normalized key → cross-tenant.

### Path passed to `os.path.join` then to S3 SDK

Python:

```python
key = os.path.join("tenants", tenant_id, user_path)
# os.path.join does NOT resolve .. — but if user_path starts with /,
# tenant_id segment is DROPPED: os.path.join("a", "/b") == "/b"
```

Absolute-path injection works against `os.path.join` regardless of S3 backend.

### Object-store backend with FUSE mount

Some apps mount S3/GCS via `goofys`, `s3fs-fuse`, `gcsfuse` → filesystem layer DOES resolve `..`. Traversal against FUSE-mounted bucket behaves like normal filesystem. Fingerprint: response headers show local-server signatures, NOT S3 signatures.

---

## How NOT to Misclassify

| Observation | WRONG conclusion | RIGHT conclusion |
|-------------|------------------|------------------|
| 404 on `fileKey=../../tenant-B/x.pdf` against S3-backed endpoint | "Filtered — try encoding variants" | Object-store treats `..` literally — verify backend, STOP if pure concat |
| 403 from S3 on traversal payload | "ACL blocks cross-tenant — try bypass" | 403 likely = bucket-level deny on unknown key prefix; not auth failure |
| Presigned URL contains target tenant ID in path | "Traversal worked — got presigned URL" | Check if URL signature covers traversal sequences — S3 rejects on GET |
| `NoSuchKey` XML body | "Endpoint exists, key validated" | S3 returns NoSuchKey for ANY non-existent key; not a traversal signal |
| HEAD 200 on traversal payload | "Traversal succeeded" | Verify GET returns target file, not redirect or empty body. Some proxies 200 on HEAD then 404 on GET |

---

## Reporting Bar

Object-store-backed file endpoints REQUIRE explicit backend verification before submission. Acceptable evidence chain:

1. Backend fingerprint (response headers, redirect target, error body) — proves storage layer
2. Probe matrix (baseline + literal + encoded + same-prefix) — proves resolver location
3. Cross-tenant retrieval — actual file content from OTHER tenant prefix returned

Missing step 1 OR 2 → ABORT submission. Step 3 with verified 200 + foreign-tenant content = valid finding.

Triplet present → submit with explicit caveat: "Backend is `<S3|GCS|Azure>`; resolver normalizes via `<function>` before key construction; cross-tenant read confirmed via `<request-id>`."

---

## References

- AWS S3 Object Key Naming: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-keys.html (keys are opaque sequences of Unicode characters)
- GCS Object Naming: https://cloud.google.com/storage/docs/objects#naming (flat namespace; `/` is convention only)
- Azure Blob Naming: https://learn.microsoft.com/en-us/rest/api/storageservices/naming-and-referencing-containers--blobs--and-metadata
- cURL `--path-as-is`: https://curl.se/docs/manpage.html#--path-as-is
- RFC 3986 §5.2.4 (dot-segment normalization rules) — see `rfc3986-uri-syntax.md`

---

## Cross-References

- `directory-traversal-overview.md` — baseline traversal payloads and encoding table
- `multitenant-write-traversal-cdn-js-overwrite.md` — multi-tenant write traversal across filesystem backend (contrast case)
- `microservice-api-path-traversal-oauth-token-theft.md` — API gateway path segment traversal (different layer)
