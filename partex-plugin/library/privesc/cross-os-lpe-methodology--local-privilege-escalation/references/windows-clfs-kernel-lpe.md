# Windows CLFS Kernel Local Privilege Escalation

Windows Common Log File System driver (`clfs.sys`) processes Base Log File (BLF) structures in kernel mode. Two distinct exploit chains target CLFS BLF parser: (1) type confusion between client/container context records → bypass offset validation → corrupt vtable pointer; (2) missing bounds check on `SignaturesOffset` field in BLF Base Block → out-of-bounds `memset` → corrupt `CClfsContainer` pointer. Both achieve arbitrary kernel write → token replacement → SYSTEM.

## Indicators

- `clfs.sys` unpatched for context type validation or `SignaturesOffset` bounds checks
- Ability to create `.blf` files in writable directory (standard user capability)
- `CreateLogFile` / `DeleteLogFile` API calls permitted for current user
- No ETW or integrity monitoring on CLFS BLF file creation

---

## Variant 1: Type Confusion via cidNode.cType Mismatching

CLFS base log files store metadata in `_CLFS_BASE_RECORD_HEADER` w/ arrays of offsets pointing to client contexts (`rgClients[]`) and container contexts (`rgContainers[]`). Each context has `cidNode.cType`:
- `0xC1FDF007` — client context (min size `0xb8` bytes)
- `0xC1FDF008` — container context (min size `0x60` bytes; contains `pContainer` vtable ptr)

`CClfsBaseFile::ValidateRgOffsets` enforces minimum inter-record spacing based on `cType` — but never verifies record in `rgClients[]` carries client type value. Setting client context's `cType = 0xC1FDF008` → validator applies smaller container spacing (`0x60`), allowing fields at offsets `0x60`–`0x88` to overlap with next container context's fields at `0x00`–`0x28`.

**Exploitation chain:**
1. Craft BLF w/ fake client context where `cidNode.cType = 0xC1FDF008`
2. Set `pcbContainer` so container file size resolves to user-space address when used as pointer
3. Open log file — passes `ValidateRgOffsets` due to type confusion
4. Call `DeleteLogFile` → set `*(ClfsLogFcbPhyObj + 0x15C) |= 0x10` → enable `FlushMetadata` to write `eState`
5. Close log file — `FlushMetadata` writes `eState` into "client context"; due to field overlap, corrupts adjacent container's `pContainer` ptr to user-controlled address
6. `RemoveContainer` calls virtual function through corrupted vtable ptr (forged in user space)
7. Gadgets: `nt!FsRtlPrivateResetLowestLockOffset` (assigns `rcx` to `rdx`) + `nt!XmXchgOp` (arb write via controlled `rcx` struct)
8. Overwrite `_EPROCESS.Token` or set `_KTHREAD.PreviousMode = 0`

```
BLF crafting layout:

[_CLFS_BASE_RECORD_HEADER]
  rgClients[0] = offset_A   <- "client" context with cType = 0xC1FDF008 (container type)
  rgContainers[0] = offset_B

[At offset_A] Fake client context:
  cidNode.cType = 0xC1FDF008   // container spacing 0x60 in ValidateRgOffsets
  eState        [+0x88]        // FlushMetadata writes here
                               // due to overlap, corrupts pContainer at offset_B

[At offset_B] Real container context (0x60 from offset_A):
  pContainer    [+0x00]        // overwritten by eState write → vtable → user-controlled memory
```

Fix: `cType` check in `CClfsBaseFile::GetSymbol` enforces only `cType = 0xC1FDF007` accepted as client contexts.

---

## Variant 2: SignaturesOffset Out-of-Bounds Write and Token Replacement

BLF Base Block at offset `0x800` in `.blf` file contains `CLFS_LOG_BLOCK_HEADER` (0x70 bytes) w/ `SignaturesOffset` field. Missing bounds check allows `CClfsLogFcbPhysical::ResetLog` during `CreateLogFile` to overwrite `SignaturesOffset` with `0xFFFF0050`. Abnormal value bypasses `cbSymbolZone` bounds check in `CClfsBaseFilePersisted::AllocSymbol` → `memset` writes out-of-bounds into adjacent `CLFS_CONTAINER_CONTEXT`, corrupting `pContainer` pointer.

On `CloseHandle`, `CClfsBaseFilePersisted::RemoveContainer` dereferences corrupted pointer → kernel code exec via forged vtable.

**Two-phase Windows 11 exploit (PipeAttribute heap objects):**

**Phase 1 — Arbitrary read:**
1. Create anonymous pipe + add `PipeAttribute`; locate kernel addr via `ZwQuerySystemInformation(SystemBigPoolInformation)`
2. Heap spray: place `addr_EPROCESS_System & 0xFFFFFFFFFFFFF000` at offset `0xFFFFFFFF`
3. Fake `CClfsContainer` vftable at `0x5000000`; gadgets: `ClfsEarlierLsn` (sets `RDX = 0xFFFFFFFF`) then `SeSetAccessStateGenericMapping` (copies from `[RDX]` into `PipeAttribute.AttributeValue`)
4. Read pipe attribute via `NtFsControlFile(0x110038)` → leaks System `_TOKEN` address

**Phase 2 — Token replacement:**
1. Second CLFS trigger; spray `System_token_value` at `0xFFFFFFFF`, target `addr_of_current_EPROCESS.Token - 8`
2. `SeSetAccessStateGenericMapping` overwrites `EPROCESS.Token` → process is now SYSTEM
3. Spawn `cmd.exe`

**Windows 10 variant:** Single trigger; overwrite `PreviousMode` offset `0x232` in `_ETHREAD` → `0` via `SeSetAccessStateGenericMapping` → unconstrained kernel write for token replacement. Restore `PreviousMode` before spawning shell.

**Generic gadget:** `nt!RtlClearBit` (BTR instruction clears single bit at `[RDX+0]`) → safely zero `PreviousMode` byte w/o clobbering adjacent `AffinityFill`.

```c
// Phase 1: Setup
HANDLE hPipe[2];
CreatePipe(&hPipe[0], &hPipe[1], NULL, 0x1000);
// Add pipe attribute via NtFsControlFile (code 0x11003C)
// Locate PipeAttribute kernel address via SystemBigPoolInformation

// Trigger CLFS corruption (.blf with SignaturesOffset = 0xFFFF0050)
// CreateLogFile → ResetLog → AllocSymbol bypasses cbSymbolZone → out-of-bounds memset
// Corrupts CLFS_CONTAINER_CONTEXT.pContainer

// Heap spray at 0xFFFFFFFF with EPROCESS_System page-aligned address
// Gadgets: ClfsEarlierLsn (RDX=0xFFFFFFFF) + SeSetAccessStateGenericMapping
// Read via NtFsControlFile(0x110038) → System TOKEN address

// Phase 2: Token replacement
// Second CLFS trigger; spray System_token_value at 0xFFFFFFFF
// SeSetAccessStateGenericMapping overwrites Token → spawn cmd.exe
```

---

## Validation

```powershell
(Get-Item "C:\Windows\System32\drivers\clfs.sys").VersionInfo.FileVersion
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20
Get-ChildItem C:\Users\Public\ -Filter "*.blf" -ErrorAction SilentlyContinue
```

Detection indicators:
- Creation of multiple `.blf` files in `C:\Users\Public\` by non-standard processes
- `ZwQuerySystemInformation` with `SystemBigPoolInformation` (class `0x42`)
- `NtFsControlFile` with codes `0x11003C` / `0x110038` (pipe attribute manipulation)
- `CreateLogFile`/`DeleteLogFile` from user-interactive processes
- Kernel ETW CLFS events w/ anomalous `cType = 0xC1FDF008` in `rgClients`

Post-SYSTEM: enumerate open token handles w/ `NtQuerySystemInformation(SystemHandleInformation)` → duplicate domain admin tokens → `ImpersonateLoggedOnUser`/`CreateProcessWithTokenW`.

## Key Takeaways

- CLFS BLF parsing complexity (nested context arrays, type-dependent offset validation, vtable-through-pointer cleanup) = persistent kernel LPE target; each incremental fix bypassable until root check added
- Type confusion bugs arise when validation branches on attacker-controlled type field w/o verifying field matches structural role — both type identity and record's position in array must be checked
- Heap feng shui via `ZwQuerySystemInformation(SystemBigPoolInformation)` = reliable technique for locating kernel bigpool allocations when tag + size known
- `PipeAttribute` provides convenient kernel read/write target — `AttributeValue` readable from userspace, kernel addr locatable via bigpool enumeration
