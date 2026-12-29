---
id: reverse/binary-triage
title: Reverse Engineering Binary Triage
domain: reverse
tags: [reverse, elf, pe, objdump, strings, symbols, decompile, stripped, go, rust, apk, pyc, rizin, gdb, qemu]
triggers: [reverse, decompile, stripped, obfuscated, keygen, vm, apk, pyc, crackme, license, validator, exec format error]
summary: Identify binary format/arch, recover symbols and validation logic with the available CLI or Python toolchain, then choose static vs dynamic analysis.
---
# Reverse Engineering Binary Triage

## 1. Acquire & Identify
```bash
file ./target
readelf -hW ./target 2>/dev/null || objdump -f ./target
readelf -lW ./target 2>/dev/null | rg 'INTERP|GNU_STACK'
python3 -c "from pwn import *; print(ELF('./target').checksec() if ELF('./target').header else '')" 2>/dev/null
```
- Remote challenge page? download the artifact to `artifacts/` first (`curl -o artifacts/target <url>`), then analyze locally.
- Windows/MSYS host: use `wsl -e objdump -d -M intel ./target`, `wsl -e readelf -sW ./target`, `wsl -e gdb -q ./target`; execute ELF via `wsl -e ./target args`. `Exec format error` = ELF on Windows or wrong architecture (check `file`/`readelf -h`; use `qemu-aarch64`/`qemu-x86_64` on non-native ELF).
- Linux container: `objdump`, `readelf`, `nm`, `strings`, `gdb`, `radare2`/`rizin`, `qemu-user`, `gdb-multiarch` are normally available; if missing, use `pwn`/`capstone`/`pyelftools`/`lief` in Python.
- Language hints: Go `go1.` symbols; Rust `rustc`/`_ZN`; UPX `UPX!` -> `upx -d` or `binwalk`; APK zip -> `reverse/mobile-apk`; `.pyc` -> matching `uncompyle6`/`dis`; .NET `BSJB`/`mscoree.dll`.

## 2. Static Analysis Workflow
```bash
strings -a -n 5 ./target | head -n 80
strings -a -n 5 ./target | rg -i 'flag|correct|wrong|input|password|usage|secret|denied' | head -n 40
nm -C ./target 2>/dev/null | rg -i 'main|check|verify|flag|encrypt|decrypt'
objdump -d -M intel ./target > artifacts/disasm.txt
r2 -A -q -c 'afl; pdf @ main; q' ./target   # or: rizin -A -q -c 'afl; pdf @ main;q' ./target
```
- Locate xrefs: get string virtual address (`strings -t x` or `.rodata` dump), then `rg -n '<addr>' artifacts/disasm.txt` or `r2 -A -q -c 'izz~flag; axt @ <addr>' ./target`.
- Find `strcmp`/`memcmp`/`puts`/`printf` call sites and lift surrounding blocks. For stripped binaries: entry point -> `__libc_start_main` argument -> main (gdb `starti`, `info files`).
- Data extraction: `objdump -s -j .rodata -j .data ./target | head -n 200`, `readelf -x .rodata ./target`.
- Rizin/radare2 decompiler plugin may be absent; use `pdg`/`pdc` if available, otherwise disassembly + `capstone` Python.

## 3. Dynamic Analysis
```bash
strace -f ./target 2>&1 | head -n 80
ltrace -f ./target 2>&1 | head -n 80
gdb -q -batch -ex 'set pagination off' -ex 'starti' -ex 'info files' \
    -ex 'b strcmp' -ex 'run AAAA' -ex 'x/s $rdi' -ex 'x/s $rsi' ./target
```
- Break at comparisons/length checks, inspect registers/buffers; patch branches in a copy if anti-debug or opaque predicates block analysis.
- Non-native arch: `qemu-aarch64 -L /usr/aarch64-linux-gnu ./target`, or `qemu-aarch64 -g 1234 ...` + `gdb-multiarch -ex 'target remote :1234'`.
- `angr` (if installed): symbolic execution for constraint checks; otherwise use `unicorn` + `z3` or manual inversion (see `reverse/symbolic-constraints`).

## 4. Common Patterns
| Pattern | Attack |
| :--- | :--- |
| Direct `strcmp(input, "flag{...}")` | Read constant from `.rodata`/disasm |
| Byte-by-byte comparison loop | Extract expected bytes from data section or invert transform |
| XOR/add/sub/rotate transform | Recover key from disasm; write inverse Python script |
| Custom VM / bytecode interpreter | See `reverse/obfuscation-vm` |
| Math/constraint checks | See `reverse/symbolic-constraints` (z3/angr) |
| Packed/obfuscated | Unpack, dump memory at OEP, patch anti-debug |

## 5. Extract & Verify
- Write solver to `artifacts/solve.py`; run it against the binary or remote endpoint and search output for the flag pattern (use the challenge's stated format, or inspect `strings`/memory dumps).
- If the flag is generated at runtime, break at comparison/output and dump registers/memory.
- Record architecture, protection flags, key addresses, solver path, and final command in `facts.jsonl` with evidence refs.

## Pitfalls
- Do not trust `strings` alone; flags may be XORed, split, or generated at runtime.
- Check endianness and architecture before interpreting constants.
- A 60s default command timeout kills long symbolic/fuzz runs: call `exec_shell` with `timeout_sec=300` or run in background and poll.
- Do not re-discover tool availability each epoch; the Runtime Environment line tells you what exists.
