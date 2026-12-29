---
id: reverse/firmware-wasm
title: Firmware, Embedded & WebAssembly Reversing
domain: reverse
tags: [reverse, firmware, embedded, squashfs, ubifs, jffs2, qemu, wasm, webassembly, iot, router]
triggers: [firmware, bin, img, squashfs, ubifs, jffs2, router, iot, embedded, wasm, webassembly, wat]
summary: Extract firmware filesystems, find credentials/validation binaries, emulate with qemu, and reverse WebAssembly modules.
---
# Firmware, Embedded & WebAssembly Reversing

## 1. Firmware Extraction
```bash
file firmware.bin
binwalk firmware.bin
binwalk -e firmware.bin -C artifacts/fw_extract
```
- `binwalk -e` extracts SquashFS/JFFS2/UBIFS/cramfs; if extraction is incomplete, inspect offsets and `dd` manually:
```bash
binwalk firmware.bin | head -n 40
dd if=firmware.bin of=rootfs.sqsh bs=1 skip=<offset>
file rootfs.sqsh
```
- SquashFS: `unsquashfs rootfs.sqsh` if installed (`which unsquashfs`); otherwise `binwalk -e` or `7z` if present. Check `strings`/`rg` on raw image for flag/credentials.
- Look for `/etc/passwd`, `/etc/shadow`, `/etc/config/*`, `/www`, `/usr/bin`, `/bin`, `init.d`, startup scripts, hardcoded keys/certs, `flag*` files.
- Search secrets/flag: `rg -a -i 'flag|password|secret|key|token' artifacts/fw_extract | head -n 100`.

## 2. Analyze Embedded Binaries
- Identify architecture: `file <binary>` / `readelf -h` (MIPS/ARM/ARM64/x86). Use `objdump -d` if it supports arch; otherwise `strings` + `python3` (capstone may be available via pwntools).
- Find custom daemons/config parsers: strings for URLs, `httpd`, `login`, `flag`, `password`, `check`.
- Check init scripts for how services are launched and where flags/secrets are stored.
- Web admin panels: inspect `/www`/`/web` for credentials and hidden endpoints; start emulation if needed.

## 3. Emulate with qemu-user
- Check `which qemu-mips qemu-mipsel qemu-arm qemu-aarch64` (qemu-user package installs all).
- Run a single binary:
```bash
cp $(which qemu-mips-static) /tmp/ 2>/dev/null || true   # if static qemu available
qemu-mips -L artifacts/fw_extract/squashfs-root ./usr/bin/target
qemu-mips -L artifacts/fw_extract/squashfs-root -E LD_PRELOAD= ./usr/bin/target arg1
```
- If binary is dynamically linked and libs exist in extracted rootfs, `-L <rootfs>` finds them. For networking/daemon, `chroot` or `proot` may be absent; patch/run with `-L` and arguments.
- If emulation fails due to missing kernel features, focus on static analysis or emulate only the check function in Python/C.

## 4. WebAssembly (WASM) Reversing
- Identify WASM: magic `\0asm` (`file`, `xxd | head`), `.wasm` files, `WebAssembly.instantiate` in JS.
- Check for `wasm2wat`/`wasm-decompile`/`wasmtime`; if absent, parse binary with Python:
  - Section IDs: 1 type, 2 import, 3 function, 4 table, 5 memory, 6 global, 7 export, 10 code, 11 data.
  - Extract strings/data segments and function bodies; look for constants, base64, flag checks.
- Use browser/Node if available to call exported functions and observe input/output; otherwise write a small Python interpreter for the specific validation function or use `z3` on constraints.
- Search data section for flag fragments: `strings -n 4 app.wasm | rg -i 'flag|correct|wrong'`.
- If JS wrapper contains flag logic/keys, inspect bundled JS (`rg` for `WebAssembly`, `atob`, `Uint8Array`, `fetch`).

## 5. Verify & Extract
- Reconstruct expected input/flag; test against the emulated binary or remote service.
- Search all extracted firmware artifacts for flag pattern: `rg -a -o '[A-Za-z0-9_]{2,20}\{[^}]{4,200}\}' artifacts/`.
- Record firmware type/arch, extraction path, and flag path in `facts.jsonl`.

## Pitfalls
- `binwalk -e` may create nested directories; search recursively for flag files.
- Big-endian vs little-endian MIPS matters (`qemu-mips` vs `qemu-mipsel`).
- WASM data segments are often obfuscated/XORed; check JS wrapper for decode logic.
