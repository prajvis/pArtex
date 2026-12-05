# Android FLAG_SECURE Misuse — Screen Capture Credential Leak via Unprotected UI Components

## Overview

`FLAG_SECURE` prevents screenshots/recording only on specific `Activity` window — not child `Fragment`, `Toast`, `Dialog`, `PopupWindow`, or `Spinner`. MediaProjection API captures credentials displayed in these unprotected secondary windows.

## Indicators of Vulnerability

- App displays sensitive data in Fragments, Toasts, Dialogs, or Spinners
- `FLAG_SECURE` set on Activity windows only, not all `WindowManager.addView` calls
- App is password manager, banking, or credential management application
- "Copy to clipboard" toasts or "show password" dialogs display cleartext credentials

## Exploitation Methodology

1. Decompile and check for incomplete `FLAG_SECURE` coverage:
   ```bash
   apktool d target.apk -o decompiled/

   # Check FLAG_SECURE usage — look for gaps (should appear on ALL window types)
   grep -r "FLAG_SECURE" decompiled/smali/

   # Check if only on Activities (insufficient)
   grep -r "setFlags.*FLAG_SECURE\|addFlags.*FLAG_SECURE" decompiled/smali/ | head -20

   # Look for Dialog, Toast, PopupWindow, Spinner near sensitive fields
   grep -r "Toast\|Dialog\|PopupWindow\|Spinner" decompiled/smali/ | grep -v "import"
   ```

2. Use Frida to verify FLAG_SECURE gaps at runtime:
   ```javascript
   // Hook WindowManager.addView to log security flags on all window additions
   Java.perform(function() {
     var WindowManager = Java.use('android.view.WindowManager');
     var wm = Java.use('android.view.ViewManager');
     wm.addView.overload('android.view.View', 'android.view.ViewGroup$LayoutParams').implementation = function(view, params) {
       if (params.flags !== undefined) {
         var FLAG_SECURE = 0x00002000;
         var secured = (params.flags & FLAG_SECURE) !== 0;
         console.log('[addView] secured=' + secured + ' view=' + view.$className);
       }
       return this.addView(view, params);
     };
   });
   ```

3. Install screen recording app (MediaProjection-based) on target device.

4. Trigger sensitive UI flows:
 - Password display: "Show password" toggle → credentials in Dialog/Fragment
 - Copy-to-clipboard confirmations: Toast echoing credential value
 - Key material display: "reveal" views in Fragment overlay
 - Auto-complete dropdowns: Spinners/PopupWindows listing stored credentials

5. Review recording — sensitive data visible confirms vulnerability.

6. Verify via `adb` screenshot:
   ```bash
   # Take screenshot while sensitive UI component is visible
   adb shell screencap /sdcard/test_capture.png
   adb pull /sdcard/test_capture.png
   # Credential visible in PNG = FLAG_SECURE not set on that window
   ```

## Example Requests and Responses

```bash
# Static check — incomplete FLAG_SECURE coverage
grep -r "FLAG_SECURE" decompiled/smali/
# Returns: setFlags(FLAG_SECURE) only in MainActivity.smali
# Missing: PasswordDialog.smali, ClipboardToast.smali, LargeTypeFragment.smali

# Dynamic: Frida output showing unprotected window addition
[addView] secured=false  view=android.widget.Toast$TN   # Toast window not secured
[addView] secured=false  view=com.app.ui.PasswordDialog  # Dialog window not secured
[addView] secured=true   view=com.app.ui.MainActivity    # Activity IS secured (insufficient)

# ADB screenshot during toast display
adb shell screencap /sdcard/capture.png && adb pull /sdcard/capture.png
# Result: capture.png contains cleartext password from clipboard toast
```

## Validation and Impact Demonstration

**Confirm:** Start screen recording (MediaProjection or `adb screenrecord`); interact with sensitive UI components. Recording captures credential values = confirmed.

**POC:**
1. Install target app and screen recording app
2. Start recording
3. Open target app → navigate to flow displaying sensitive data in Toast or Dialog
4. Stop recording — credential appears in frame
5. Screenshot at that frame as evidence

**Severity: P2 High** — requires co-installed malicious/compromised app; extracts plaintext credentials including master passwords or encryption keys.

## Key Takeaways

- `FLAG_SECURE` not inherited — each `Window` instance (Activity, Dialog, Toast, PopupWindow, Spinner) must individually set flag
- Check any sensitive data displayed outside main `Activity`: toasts, dialogs, dropdowns, fragments creating own Window context
- Fix: set `FLAG_SECURE` on every `WindowManager.addView` call and every Dialog/Toast/PopupWindow displaying protected content
- `Toast` particularly difficult — creates system-level windows; use Snackbar within Activity instead
- Combine with malicious accessibility service or Cloak & Dagger for zero-interaction exploitation
