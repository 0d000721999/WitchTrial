---
id: reverse/mobile-apk
title: Android APK & Mobile App Reversing
domain: reverse
tags: [reverse, android, apk, dex, smali, jadx, apktool, frida, native-lib, manifest]
triggers: [apk, android, dex, smali, manifest, mobile, frida, jadx, apktool, aab]
summary: Unpack APK/AAB, inspect manifest and DEX strings, recover flag validation from smali/native libs, and verify with emulator or Frida when available.
---
# Android APK & Mobile App Reversing

## 1. Unpack & Inspect
```bash
unzip -l app.apk | head -n 50
unzip -o app.apk -d artifacts/apk
strings -n 5 artifacts/apk/classes*.dex | rg -i 'flag|password|secret|http|api|key|token|native|check' | head -n 60
```
- `AndroidManifest.xml` is binary AXML; if `apktool`/`aapt` available (`which apktool aapt aapt2`), decode:
```bash
apktool d -f -o artifacts/apk_dec app.apk
aapt dump badging app.apk
```
- Otherwise use Python to search strings in manifest and `resources.arsc`; look for exported activities, deeplinks, permissions, and `android:debuggable`.

## 2. DEX / Smali Analysis
- If `jadx` exists: `jadx -d artifacts/jadx app.apk` and grep for flag logic.
- If `apktool` exists: inspect `smali*/` with `rg -i 'flag|check|verify|equals|decrypt|native'`.
- If neither: use `strings` on `classes*.dex` to find class/method names, URLs, constants, and flag fragments; DEX string table is UTF-8 with length prefixes, so `rg -a` works.
- Native libs: `unzip -l app.apk | rg 'lib/'`; extract `.so`, then use `strings`, `readelf -s`, `objdump -d` (or `reverse/binary-triage`). Check JNI functions (`Java_*`).

## 3. Common Flag Locations
- Hardcoded in DEX/resources/native `.so`.
- Built from parts (XOR/base64/ROT/reversed chunks) in Java/Kotlin or native code.
- Fetched from remote API (inspect URLs, try `curl` with headers/params from code).
- Validated via certificate pinning / root detection / emulator checks (patch smali or hook with Frida).
- Stored in `assets/`, `res/raw/`, `shared_prefs`, or SQLite DB created at runtime.

## 4. Dynamic Analysis (if device/emulator + adb available)
```bash
adb install app.apk
adb shell pm list packages | rg <pkg>
adb logcat | rg -i 'flag|token|http'
adb shell run-as <pkg> ls -la
```
- Frida (if installed on device): hook `java.lang.String.equals`, `Cipher.doFinal`, `System.loadLibrary`, native `strcmp`; dump arguments/returns.
- Without emulator: static patch or emulate native function with `qemu-user` if ARM libs available, or reimplement logic in Python.

## 5. Verify & Extract
- Reconstruct expected input or decrypted flag, verify against app logic (e.g., run the same transform in Python).
- Search all extracted files with `rg -a -o '[A-Za-z0-9_]{2,20}\{[^}]{4,200}\}' artifacts/apk`.
- If app decrypts flag from remote, replay API call with `curl` and exact headers.

## Pitfalls
- APK may contain multiple DEX files (`classes2.dex`, ...); inspect all.
- Obfuscated names (ProGuard/R8) hide class names; focus on string constants, URLs, and native libs.
- Check `META-INF` signatures and `assets` for hidden blobs; `binwalk` can find embedded archives.
- Log extracted package name, activity, and key constants in `facts.jsonl`.
