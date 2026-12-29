---
id: evasion/anti-analysis
title: Anti-Debug, Anti-VM & Sandbox Analysis Bypass
domain: evasion
tags: [anti-debug, anti-vm, sandbox, ptrace, timing, obfuscation, packing, emulator, gdb, detection]
triggers: [anti-debug, debugger, ptrace, vm, sandbox, qemu, virtual, timing, detection, exits, obfuscated]
summary: Identify and bypass anti-debug/anti-VM/sandbox checks in binaries and scripts so analysis can continue and flag logic can run.
---
# Anti-Debug, Anti-VM & Sandbox Analysis Bypass

## 1. Identify Anti-Analysis Checks
- Linux: `strace -f ./target` / `gdb` shows early `exit` or `SIGTRAP`; look for `ptrace`, `/proc/self/status` `TracerPid`, `getppid`, `LD_PRELOAD`, `dladdr`, timing (`clock_gettime`, `rdtsc`), `/sys/class/dmi/id/*`, `cpuid` hypervisor bit.
- Windows: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `BeingDebugged` PEB flag, `QueryPerformanceCounter`, `cpuid` (hypervisor), registry keys, process names (`x64dbg`, `ida`, `wireshark`, `vbox`), MAC addresses.
- Static clues: strings `debugger`, `vmware`, `vbox`, `qemu`, `sandbox`, `ptrace`, `TracerPid`; imports `ptrace`, `IsDebuggerPresent`, `NtQueryInformationProcess`.
- Packing/obfuscation: see `reverse/obfuscation-vm`.

## 2. Bypass Linux Anti-Debug
- **ptrace(PTRACE_TRACEME) fails under gdb** because debugger already attached. Patch the call to return 0:
```bash
gdb -q ./target
(gdb) starti
(gdb) break ptrace
(gdb) commands
> return 0
> continue
> end
(gdb) continue
```
- Or patch the binary: find `call ptrace` and replace with `xor eax,eax; nop...` using `objdump` + Python byte patch (backup original).
- **TracerPid check**: under gdb, patch the comparison branch (`jne`/`je`) or set a breakpoint before the check and jump. Alternatively use `LD_PRELOAD` shim to fake `/proc/self/status` reads (hook `fopen`/`open`/`read`).
- **Timing checks**: patch branch or use `gdb` to set registers; for `rdtsc` loops, skip the comparison (`set $rip = ...`).
- **Parent process checks**: run under a wrapper whose name mimics expected parent (`exec -a bash ./target`), or patch `getppid`.
- If program uses `SIGTRAP` as control flow (not anti-debug), let it run and set `handle SIGTRAP nostop noprint pass` in gdb.

## 3. Bypass Anti-VM / Sandbox
- **CPUID hypervisor bit**: patch check or run on bare metal if possible; in qemu use `-cpu host` (if KVM) to hide hypervisor.
- **DMI/registry/MAC checks**: patch branch; or set env/files to expected values (`/sys/class/dmi/id/product_name` not writable inside container; use `LD_PRELOAD` hook on `open`/`fopen` to fake content).
- **Process/file scans**: hide analysis tools from `/proc`/filesystem using `LD_PRELOAD` or mount namespace (`unshare -m`); rename `gdb` or run via `python`-based debugger.
- **Sleep/acceleration checks**: patch sleep calls or wait; avoid long sleeps by patching timeout comparison.
- **Sandbox detection via user count/uptime/hostname**: patch or fake via `LD_PRELOAD`/namespace.

## 4. General Analysis Strategy
- First run under `strace` to see syscalls and where it exits; compare with `ltrace`.
- Use `gdb` with `catch syscall ptrace`, `break exit`, `rbreak` on suspicious functions.
- If anti-debug kills the process silently, set breakpoints at `_exit`/`exit` and inspect call stack to find the check.
- If binary is packed and anti-debug is inside stub, dump memory after unpacking at OEP (see `reverse/obfuscation-vm`).
- For scripts (Python/JS/PowerShell), grep for `sys.settrace`, `ptrace`, `IsDebuggerPresent`, `VMware`, then patch/stub.

## 5. Verify & Extract
- Once bypassed, run to validation logic, extract flag/expected input, and verify by running the binary with the input.
- Record which checks existed and how they were bypassed (patch address/LD_PRELOAD/gdb command) in `facts.jsonl`.

## Pitfalls
- Don't waste time fully un-packing if you can dump the decrypted check function at runtime.
- Patches change addresses; recompute offsets after any change and test locally.
- Some anti-debug checks are triggered only after a delay or on specific input; trace all paths.
