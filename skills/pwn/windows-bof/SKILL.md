---
id: pwn/windows-bof
title: Windows Binary Exploitation (PE / SEH / ROP)
domain: pwn
tags: [pwn, windows, pe, seh, rop, stack, buffer-overflow, aslr, dep, egghunter]
triggers: [exe, pe, windows, seh, eip, esp, dll, ntdll, kernel32, crash, access violation]
summary: Triage PE binaries and exploit stack overflows via EIP control, SEH overwrite, ROP gadgets, or egghunter when DEP blocks shellcode.
---
# Windows Binary Exploitation (PE / SEH / ROP)

## 1. PE Triage
```bash
file ./chall.exe
python3 -c "from pwn import *; e=ELF('./chall.exe') if False else PE('./chall.exe'); print(e.checksec())"
strings -n 6 ./chall.exe | rg -i 'flag|cmd|powershell|win|success|usage' | head -n 40
objdump -d -M intel ./chall.exe | head -n 80
```
- Check architecture (x86 vs x64), ASLR/DEP/CFG via `PE.checksec()` or `readelf`-equivalent (`objdump -p` for DLL characteristics).
- Locate `main`/`win` functions via strings xrefs and `objdump -d`.
- If running under Wine is available (`which wine`), test locally; otherwise reason statically and verify remote.

## 2. Find Offset & Control EIP
- Generate a unique cyclic pattern with pwntools (`cyclic(1000)`), send to the vulnerable input (TCP or file), inspect crash:
  - x86: EIP = `0x616161...` -> `cyclic_find(eip)`.
  - x64: RIP overwritten; also check `rsp` for return address.
- If crash shows SEH handler overwritten (x86), exploit via SEH: `jmp short` + next SEH pointer + handler address.
- If only stack buffer and no direct EIP (e.g., stack cookie), look for `/GS` bypass, exception handler overwrite, or format string.

## 3. DEP / ASLR Bypass
- **DEP (NX) enabled**: use ROP (`ROPgadget` not installed; use pwntools `ROP(pe)` or find gadgets via `objdump -d` + `rg`). On x86, `VirtualProtect`/`VirtualAlloc` call or `ret2libc` (`WinExec`, `system` in msvcrt) if imported.
- **ASLR enabled**: leak a module base via stack/format string, or use non-ASLR module if present; partial overwrite of return address within same module (low 12 bits fixed) can jump to `win`/gadget without leak.
- **x86 SEH**: overwrite handler with gadget `pop pop ret` and next SEH with short jump to shellcode; DEP bypass via `VirtualProtect` ROP or `SetProcessDEPPolicy`.
- **x64**: ROP chain with `pop rcx; ret`, call `WinExec("cmd /c type flag.txt", 0)` or `system`; watch shadow space (32 bytes) and stack alignment.
- If imported `system`/`WinExec` exists in IAT, call directly with argument pointer in `.data` (write command string via `read`/`recv` if available).

## 4. Shellcode & Egghunter
- If stack executable (DEP off), send shellcode (`msfvenom` absent; write small x86/x64 shellcode or use pwntools `shellcraft` if target linux only — for Windows use known `WinExec` shellcode bytes).
- If buffer space is limited, stage shellcode in heap/stack via `recv` then jump to it (egghunter for small overwrite).

## 5. Flag Retrieval
- Command payload: `cmd /c type C:\flag.txt`, `powershell -c "Get-ChildItem -Recurse -Filter *flag* | Select-String flag"`, or `dir C:\` then `type`.
- If exploit gives shell, run `dir C:\Users\*`, `type C:\flag*`, `type C:\Users\*\Desktop\flag*`.

## Pitfalls
- Confirm whether the service is 32-bit or 64-bit; calling conventions differ (`cdecl` vs `fastcall`/x64).
- Null bytes in payload: use `send` not string functions; avoid bad chars (`\x00`, `\x0a`, `\x0d`).
- If ASLR blocks static addresses, find a leak or partial overwrite first.
- Log exact offset, gadget addresses, and payload in `facts.jsonl`.
