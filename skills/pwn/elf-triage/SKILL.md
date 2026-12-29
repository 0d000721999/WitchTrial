---
id: pwn/elf-triage
title: ELF Binary & Mitigation Triage
domain: pwn
tags: [pwn, elf, checksec, gdb, rop, heap, seccomp, libc, readelf, pwntools, qemu, rizin, radare2, objdump]
triggers: [elf, binary, segfault, libc, canary, pie, nx, relro, stripped, seccomp, crash, exec format error]
summary: Tool-aware ELF triage: arch/mitigations, static + dynamic analysis, cross-arch execution, and bug classification.
---
# ELF Binary & Mitigation Triage

## 1. Check What Tools Exist First (do not repeat every step)
```bash
for c in file strings objdump readelf nm gdb gdb-multiarch rizin r2 radare2 \
         patchelf qemu-x86_64 qemu-aarch64 strace ltrace checksec \
         ROPgadget ropper one_gadget seccomp-tools; do
  command -v "$c" >/dev/null && printf "OK %s\n" "$c"
done
python3 -c "import importlib.util as u; print([m for m in ['pwn','capstone','elftools','z3','angr','lief','r2pipe'] if u.find_spec(m)])"
```
- **Windows/MSYS host**: Linux ELF tools live in WSL. Use `wsl -e objdump ...`, `wsl -e readelf ...`, `wsl -e gdb ...` and run binaries with `wsl -e ./chall [args]` (relative paths inherit cwd; translate `/c/x` to `/mnt/c/x`). An `Exec format error` usually means ELF on Windows or wrong architecture.
- **Linux container**: binutils/gdb/radare2/qemu-user/pwntools/angr are normally installed; if `objdump` is missing use `readelf`, `r2/rizin`, or Python `pyelftools` + `capstone`.
- **Python-only fallback**: `pwntools` (`ELF`, `ROP`, `asm`, `disasm`), `capstone`, `pyelftools`, `unicorn`, `z3`, `lief` work even without CLI tools.

## 2. Static Triage (always first)
```bash
file ./chall
readelf -hW ./chall | rg 'Class|Machine|Type|Entry'   # arch: x86-64/aarch64/arm/mips/riscv
readelf -lW ./chall | rg 'GNU_STACK|GNU_RELRO|INTERP'
readelf -dW ./chall | rg 'BIND_NOW|FLAGS'
readelf -sW ./chall | head -n 80                      # symbols? stripped?
readelf -n ./chall                                    # build-id / note
objdump -d -M intel ./chall | head -n 120             # or: r2 -A -q -c 'afl;pdf @main;q' ./chall
strings -a -n 6 ./chall | rg -i 'flag|/bin/sh|system|seccomp|usage|wrong|correct|win|secret' | head -n 60
python3 -c "from pwn import *; print(ELF('./chall').checksec())"
```
- Rizin/radare2: `r2 -A -q -c 'iI;iS;afl;pdf @ main;q' ./chall` (or `rizin -A -q -c ...`); use `axt @ sym.imp.strcmp` to find validation references.
- Provided libc: `strings libc.so.6 | rg 'GNU C Library'`, `readelf -sW libc.so.6 | rg ' (system|puts|__libc_start_main)@@?'`, and match build-id (`readelf -n`).
- If stripped: locate main via entry point and `__libc_start_main` argument, or run under gdb `starti`, `x/20i $pc`, `b *entry`; use `r2` `afl` after analysis.

## 3. Dynamic Triage
- Native arch: `strace -f ./chall`, `ltrace -f ./chall`; gdb batch:
```bash
gdb -q -batch -ex 'set pagination off' -ex 'run' -ex 'bt' -ex 'info registers' ./chall
```
- Non-native arch: install/use qemu-user + gdb-multiarch:
```bash
qemu-aarch64 -L /usr/aarch64-linux-gnu ./chall
qemu-aarch64 -g 1234 -L /usr/aarch64-linux-gnu ./chall &
gdb-multiarch -q ./chall -ex 'target remote :1234' -ex 'continue'
```
- Persistent gdb/rizin MCP (if configured): `mcpctl list`, `mcpctl tools gdb-mcp`, then `mcpctl call gdb-mcp <tool> '<json>'`. Otherwise batch gdb scripts and save them under `artifacts/`.
- Check protections: NX, PIE, canary, RELRO, seccomp (`seccomp-tools dump ./chall` if present).

## 4. Classify the Bug
| Observation | Likely path | Next skill |
| :--- | :--- | :--- |
| Crash on long input, saved RIP overwritten | Stack BOF | `pwn/stack-rop` |
| `printf(user_input)` or `%p` leaks | Format string | `pwn/format-string` |
| malloc/free menu, UAF/double free | Heap | `pwn/heap-glibc` |
| seccomp / only open/read/write allowed | ORW / SROP | `pwn/srop-seccomp` |
| Custom TCP/UDP protocol service | Network service | `pwn/network-service` |
| PE / Windows binary | Windows | `pwn/windows-bof` |
| Pure input validator / math check | Constraint solving | `reverse/symbolic-constraints` |

## 5. Compute Offsets Deterministically
```python
from pwn import *
context.binary = elf = ELF('./chall')
context.log_level = 'error'
p = process('./chall')
p.sendline(cyclic(256))
p.wait()
print(hex(cyclic_find(p.corefile.rip)))   # or gdb: info registers rip
```
- Record exact offset, canary/PIE/libc leaks, libc version, and gadget addresses in `facts.jsonl` with an `episodes.log:L<n>` or artifact reference.
- For long scripts (symbolic execution, brute force, fuzzing), pass `timeout_sec=300` to `exec_shell` or run in background with `nohup ... > artifacts/run.log 2>&1 </dev/null &` and poll.

## Pitfalls
- Verify `system("/bin/sh")` stack alignment (add a `ret` gadget if `movaps` crashes).
- ASLR is usually on remotely; never hardcode local absolute addresses.
- A remote service may fork per connection (same canary) or exec per request (new canary); test twice.
- Do not re-probe tool availability in every epoch; trust the Runtime Environment line and record chosen tool paths in facts.
