---
id: reverse/obfuscation-vm
title: Obfuscation, Packing, Anti-Debug & VM Reversing
domain: reverse
tags: [reverse, obfuscation, vm, packing, upx, anti-debug, control-flow, go, rust, dotnet, java]
triggers: [obfuscated, packed, upx, vm, bytecode, anti-debug, ptrace, sandbox, flattened, go, rust]
summary: Defeat packers, anti-debug/anti-VM checks, control-flow flattening, and custom VM interpreters to recover flag logic.
---
# Obfuscation, Packing, Anti-Debug & VM Reversing

## 1. Detect the Layer
```bash
file ./target
binwalk ./target
strings -n 6 ./target | rg -i 'upx|packed|protect|debugger|vm|ptrace|virtual|sandbox|qemu|gdb|ida'
readelf -SW ./target | rg -i 'upx|packed|stub|\.text|\.data'
```
- **UPX**: `upx -d ./target -o unpacked` if `upx` exists; otherwise find OEP in gdb, dump memory with `gcore`/`dump memory`.
- **Anti-debug** (Linux): `ptrace(PTRACE_TRACEME)`, `LD_PRELOAD` detection, `/proc/self/status` `TracerPid`, timing checks. Patch calls/branches in gdb or use `LD_PRELOAD` hook.
- **Anti-VM/sandbox**: CPUID hypervisor bit, MAC address, files like `/sys/class/dmi/id/product_name`, `sleep` loops. Patch conditional jumps or set fake env.

## 2. Custom VM / Bytecode Interpreter
Typical structure: a dispatch loop (`switch(opcode)` or jump table) reading bytecode from `.rodata`/`.data`; a register/memory array; `input` bytes validated by VM ops.
- Locate dispatch: `objdump -d -M intel ./target | rg -n 'jmp.*\*|jmp.*rax|jmp.*table'` or inspect the largest switch in `main`.
- Extract bytecode: identify the data blob pointer passed into the VM (`lea rdi, [rip+...]`) and size; dump via `objdump -s -j .rodata` or Python `pyelftools` (installed with pwntools).
- Recover opcode semantics: each case reads `pc`, fetches opcode, operates on registers/stack; translate to Python (symbolic or concrete) and invert the check.
- Write a Python VM emulator: implement each opcode, then either brute-force/invert or use z3 constraints on input bytes.
- If VM is huge, dump a dynamic trace: run under gdb with breakpoint at dispatch, log opcode/pc/registers for the input, then simplify.

## 3. Control-Flow Flattening & MBA
- Flattening: state variable switch (`while(1){ switch(state){... state = ...}}`). Recover original flow by tracking state transitions (emulate or symbolic execution) or patching state to follow valid path.
- MBA (mixed boolean arithmetic): simplify with `z3.simplify` / `sympy`, or use known identities; solve constraints directly with z3 instead of deobfuscating.
- Opaque predicates: evaluate with concrete inputs; patch branch or let z3 handle.

## 4. Language-Specific Notes
- **Go**: `go tool nm` (if Go installed), `strings` for `main.*`, function names survive; use `objdump -d` and focus on `main.checkFlag`.
- **Rust**: `nm -C` demangles `_ZN...`; strings include panic messages; logic often in `main`/closure.
- **Java/JAR**: `unzip -l app.jar`, `javap -c -p` if JDK present (check `which javap`), else parse class constant pool with Python.
- **.NET**: `strings` for method names; if `monodis`/`ilspycmd` absent, parse metadata with Python (`dnfile` may not be installed; use `strings` + hex).
- **Python `.pyc`**: check magic vs host `python3` version; use `marshal` + `dis`; decompilers unavailable, read bytecode.

## 5. Verification
- Once logic recovered, write solver script in `artifacts/solve.py`, run locally to confirm it prints success, then use the recovered input against remote target to obtain flag.
- Log obfuscation type, OEP/bytecode location, and solver path in `facts.jsonl`.

## Pitfalls
- Anti-debug can crash or exit silently under gdb; patch `ptrace`/`TracerPid` checks first.
- Memory dumps need correct base address (`info proc mappings`) when reconstructing.
- Don't spend hours fully deobfuscating if z3 can solve the final constraint directly.
