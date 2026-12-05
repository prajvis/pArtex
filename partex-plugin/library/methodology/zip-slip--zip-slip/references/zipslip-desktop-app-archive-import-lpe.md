# Zip Slip in Desktop Application Archive Import — Arbitrary File Write to Local Privilege Escalation

## Overview

Desktop applications accepting user-supplied ZIP archives as import inputs (component packs, templates, plugin bundles) are susceptible to Zip Slip when extraction routine concatenates destination directory with raw entry filename without validating resulting path. Attacker distributes crafted ZIP with `../` or `..\` traversal entries; victim imports archive → files written outside intended extraction directory. Depending on target paths and privilege level, escalates from arbitrary file write to code execution or persistent access.

## Indicators of Vulnerability

- App accepts ZIP through import/asset-loading feature (e.g., "Add component", "Import template", "Load plugin pack")
- No error/warning raised when importing ZIP whose entries contain `../` or `..\`
- After import, files appear outside expected output directory
- App doesn't canonicalize or validate extracted paths against destination root before writing
- No checks for absolute paths or sensitive directory writes (`System32`, `Startup`, `Program Files`)

## Exploitation Methodology

### Step 1 — Craft Malicious ZIP

```
$ 7z l zip-slip-win.zip
   good.txt                                      # benign entry
   ..\..\..\..\..\..\Temp\evil.txt               # traversal entry → C:\Temp\evil.txt
```

Reference PoC archives: https://github.com/snyk/zip-slip-vulnerability

Targeting specific paths:
```
# Unix separator variant
../../../../home/user/.bashrc

# Windows separator variant (startup persistence)
..\..\..\..\Users\<username>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.bat

# DLL hijack variant
..\..\..\Program Files\VendorName\AppName\version.dll
```

### Step 2 — Deliver and Trigger

1. Package as plausible artifact: "free design template", "component library", "plugin bundle".
2. Distribute via email, file-sharing, community forum.
3. Victim invokes archive import feature (e.g., **Components > Add custom component**).
4. Victim selects malicious ZIP — no further interaction required.

### Step 3 — Confirm Arbitrary File Write

```
# Windows
dir C:\Temp\evil.txt
dir "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\"
dir "C:\Program Files\VendorName\AppName\"
```

### Step 4 — Escalate

| Technique | Target Path | Impact |
|-----------|-------------|--------|
| DLL hijacking | `C:\Program Files\<AppName>\*.dll` | Code exec in application process context |
| System DLL planting | `C:\Windows\System32\*.dll` | Code exec as SYSTEM (if app runs elevated) |
| Startup persistence | `%APPDATA%\...\Startup\payload.bat` | Payload executes on every user login |
| Config overwrite | Application config directories | Redirect update URLs, plant malicious configs |

## Validation and Impact Demonstration

### CONFIRM — Verify Path Traversal Write

Import `zip-slip-win.zip` via app's archive import feature, then:
```
dir C:\Temp\evil.txt
# Vulnerable: file exists w/ attacker-controlled content
# Patched: file does not exist; app may raise error on import
```

### EXPLOIT — Write to Sensitive Path

```
# Craft ZIP targeting startup folder:
# Entry: ..\..\..\..\Users\<username>\AppData\Roaming\...\Startup\calc.bat
# After import, reboot or logoff/on → calc.exe launches confirming startup persistence
```

### POC — Supply Chain Distribution

```
# Package malicious ZIP as legitimate-looking asset pack
# Host on community site or send directly to victim
# Victim performs routine import action — no additional interaction
# File write executes silently with no visible indication
```

## Key Takeaways

- **Root cause**: unsanitized path concatenation — extraction routines joining destination dir with raw ZIP entry name w/o canonicalizing allow traversal to any path process can write.
- **Desktop archive import frequently overlooked**: templates, plugins, themes, component packs all constitute Zip Slip entry points.
- **Severity P1** when escalation to code execution achievable (DLL hijack or startup persistence write confirmed); P2 if limited to arbitrary file write w/o clear execution path.
- **Windows path separators require separate testing**: some apps sanitize `../` but fail on `..\`; test both, including mixed sequences (`..\/`).
- **Safe extraction requires canonicalization, not string filtering**:

```python
import os, zipfile

def safe_extract(zip_path, dest_dir):
    dest_dir = os.path.realpath(dest_dir)
    with zipfile.ZipFile(zip_path, 'r') as zf:
        for entry in zf.namelist():
            target = os.path.realpath(os.path.join(dest_dir, entry))
            if not target.startswith(dest_dir + os.sep):
                raise ValueError(f"Zip Slip detected: {entry}")
        zf.extractall(dest_dir)
```
