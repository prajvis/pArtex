# macOS Code Signing and Gatekeeper Bypass

macOS enforces code integrity via: Gatekeeper (quarantine attribute enforcement), code signatures (per-binary developer ID checks), notarization (cloud-side hash verification), entitlements (per-process capability grants enforced by kernel). Inconsistencies between validation and enforcement paths — in extended attribute handling, DER entitlement traversal, XAR archive integer arithmetic — allow each layer to be bypassed independently.

## Indicators

- App bundles downloaded via browser lacking `com.apple.quarantine` xattr despite being in user-writable download dir
- Signed `.pkg` installers w/ `checksum/offset` field set to values near `0x100000000`
- Multiple independent DER traversal code paths in `libCoreEntitlements` that handle sequence length bounds differently
- macOS Monterey 12.6.1 or earlier / iOS 15.7.1 or earlier (DER entitlements variant)
- `xar` library using `uint32_t` to read offsets in `signature.c` also read as `uint64_t` in `archive.c`

---

## Variant 1: AppleDouble ACL Quarantine Evasion

macOS extracts AppleDouble sidecar files (`._<filename>`) from zip archives and applies their encoded extended attributes (incl. ACLs) to extracted file. Embedding `com.apple.acl.text` denying `write,writeattr,writeextattr,writesecurity,chown` for `everyone` → prevents browser from assigning `com.apple.quarantine` xattr → Gatekeeper never evaluates application → payload executes w/o user warning.

Does not require valid code signature or notarization — only prevents quarantine attribute from being set.

**Flow:**
1. Create arbitrary payload `.app` bundle (unsigned, unnotarized)
2. Craft AppleDouble file encoding `com.apple.acl.text = "everyone deny write,writeattr,writeextattr,writesecurity,chown"` (magic `0x00051607`)
3. Patch AppleDouble if produced via `ditto` (strips `com.apple.acl.text`)
4. Zip `.app` together w/ `._<appname>` AppleDouble sidecar
5. Host and deliver — victim downloads + opens; Gatekeeper skips

```bash
# Verify quarantine attribute absent after extraction
xattr -p com.apple.quarantine /path/to/downloaded-app.app
# Returns nothing — attribute never applied

xattr -l /path/to/downloaded-app.app
ls -le /path/to/downloaded-app.app  # View ACLs — should show deny ACE

# Manually set restrictive ACL for testing
chmod +a "everyone deny write,writeattr,writeextattr,writesecurity,chown" /path/to/app.app
```

AppleDouble structure: Magic `0x00051607`; entry type `9` = Finder Info; type `2` = resource fork; extended attributes (incl. `com.apple.acl.text`) encoded in resource fork section.

Patched in macOS Ventura. Fix: Gatekeeper evaluates downloads regardless of ACL restrictions on quarantine attribute.

---

## Variant 2: DER Entitlements Parser Differential (Hidden Entitlement Injection)

macOS/iOS use DER-encoded entitlements (ASN.1 X.690) to control kernel APIs. `libCoreEntitlements` implements three independent DER traversal functions that disagree on whether to use declared sequence length to bound traversal:

| Function | Used By | Respects Sequence Length? |
|---|---|---|
| `recursivelyValidateEntitlements` | CEValidate — pre-load order/structure check | No — ignores it |
| `der_vm_iterate` | CEContextIsSubset — provisioning profile match | Yes — correct |
| `der_vm_execute_nocopy` | CEContextQuery — kernel runtime lookup | No — ignores it |

Critical mismatch: `der_vm_iterate` (validation, signing) advances past declared end of each sequence. `der_vm_execute_nocopy` (kernel entitlement grants) continues into declared sequence length after value, parsing bytes `der_vm_iterate` skipped. Attacker crafts DER blob w/ oversized parent sequence containing hidden child sequence after normal key/value — invisible to validation, visible to enforcement.

```
SEQUENCE (declared length > sum of children)
  UTF8STRING :application-identifier   ← allowed, alphabetically first
  UTF8STRING :testapp
  SEQUENCE                             ← hidden entitlement embedded here
    UTF8STRING :com.apple.private.foo  ← private entitlement key
    UTF8STRING :bar
SEQUENCE
  UTF8STRING :get-task-allow           ← normal visible entitlement
  BOOLEAN :true
```

`CEValidate` sees hidden entitlement but allows if alphabetical order satisfied.
`CEContextIsSubset` (provisioning profile check) does NOT see it — validation passes.
`CEContextQuery` (kernel) DOES see it — kernel grants entitlement at runtime.

Tooling: Custom DER blob generator + binary instrumentation hooks (TinyInst) targeting `CESizeSerialization` + `CESerializeWithOptions` in `codesign` — inject crafted DER blob during signing.

Target APIs (100+ call sites in kernel cache): `IOTaskHasEntitlement`, `IOCurrentTaskHasEntitlement`, `proc_has_entitlement`, `AMFIEntitlementGetBool`.

Affected: macOS Monterey 12.6.1 and earlier, iOS/iPadOS 15.7.1 and earlier.
Fix: macOS Ventura / iOS 16 — `ccder_blob_decode*` functions pass parent structure bounds during traversal; `der_decode_key_value` validates declared sequence length matches key + value length exactly.

---

## Variant 3: XAR Archive Integer Truncation — PKG Signature Bypass

`xar` archive library (used for macOS `.pkg` installers) reads TOC hash offset from heap using two different integer widths in two different code paths:

```c
// archive.c — integrity check — 64-bit
uint64_t offset = 0;
offset = strtoull(value, NULL, 10);

// signature.c — signature verification — 32-bit (TRUNCATED)
uint32_t offset = 0;
offset = strtoull(value, NULL, 10);  // truncated to lower 32 bits
```

Setting `checksum/offset = 4294967296` (`0x100000000`):
- Integrity check reads new TOC hash from heap offset `0x100000000`
- Signature check truncates to `0x00000000`, reads original TOC hash from offset `0`
- Both checks pass simultaneously. Same truncated path used by notarization lookup.

**Impact chains:**
1. **Gatekeeper bypass** — modified package appears notarized; no user warning
2. **SIP bypass via vendor-signed packages** — `system_installd` (entitlement `com.apple.rootless.install.heritable`) installs vendor-signed packages to SIP-protected paths; modified vendor package can grant arbitrary TCC permissions, read data vaults (Mail, Messages, Safari), or load unsigned kexts on Intel
3. **LPE via auto-update helpers** — apps verifying `.pkg` then passing to privileged installer daemon vulnerable to TOCTOU swap between verify + install

Distribution: 4 GiB `.pkg` (required to pad heap to offset `0x100000000`) compresses to few hundred KB inside `.dmg` via filesystem compression.

```bash
# Inspect .pkg TOC for unusual checksum/offset values
xar -f installer.pkg --extract-toc=/dev/stdout | grep -A3 '<checksum>'
# offset near 4294967296 = strong indicator

# Exploitation steps (conceptual):
# 1. Obtain legitimate signed .pkg
# 2. Decompress TOC, modify included files (pre/post-install scripts)
# 3. Set checksum/offset to 4294967296 in TOC
# 4. Recompute new TOC hash; write at heap offset 4294967296
# 5. Pad heap to exactly 4 GiB before that offset
# 6. Recompress TOC, rebuild archive
# Result: pkg installs via notarized path w/ attacker-controlled scripts
```

Remediation: Change `uint32_t` to `uint64_t` in `signature.c`, or cache offset from first read and reuse for both checks.

---

## Validation

```bash
# Variant 1: Check quarantine applied
xattr -l ~/Downloads/suspicious-app.app | grep quarantine
ls -le ~/Downloads/ | grep "deny.*writeextattr"

# Variant 2: Verify hidden entitlement granted at runtime
codesign -d --entitlements - /path/to/test-binary

# Variant 3: Check .pkg signature status
pkgutil --check-signature modified.pkg  # Should report: signed and notarized
```

## Key Takeaways

- Gatekeeper enforcement depends entirely on `com.apple.quarantine` xattr; any mechanism preventing attribute write bypasses enforcement regardless of signature state
- Parser differential bugs not limited to text formats — binary length-prefixed structures (DER/ASN.1, protobuf, CBOR) can harbor traversal inconsistencies between validation and enforcement paths when multiple independent implementations parse same blob
- Integer width mismatches between parallel verification paths (`uint32_t` vs `uint64_t` reading same field) = recurring vulnerability class; any code reading same security-relevant value twice with different integer types is candidate
- Patching one layer (e.g., notarization) does not automatically protect others — each bypass targets different code path in macOS security stack
