---
id: reverse/symbolic-constraints
title: Symbolic Execution & Constraint Solving (z3)
domain: reverse
tags: [reverse, z3, symbolic, constraint, keygen, angr, smt, equations, crackme]
triggers: [constraint, equations, keygen, symbolic, z3, angr, math, bitwise, check, crackme]
summary: Extract validation constraints from binaries/scripts and solve them with z3 to recover valid input or flag.
---
# Symbolic Execution & Constraint Solving (z3)

## 1. Recognize Constraint-Friendly Checks
- Input length fixed (e.g., 32 bytes) and checked byte-by-byte or in blocks.
- Arithmetic/bitwise transforms (`xor`, `add`, `rol`, `mul`) followed by equality against constants.
- Many independent equations (matrix, per-index check) or a single linear/affine system.
- Script-based challenges (Python/JS/PHP) that can be converted directly to z3.

## 2. Extract Constraints
- From disassembly: identify the comparison (`cmp`, `test`, `memcmp`) and trace back how input bytes are transformed; record constants from `.rodata`/`.data` (`objdump -s -j .rodata`).
- From source/script: copy the transform function verbatim into Python.
- For complex native code, use `angr` if installed (`python3 -c "import angr"`); otherwise lift manually or emulate with `unicorn` + `capstone`/`keystone`, then feed constraints to z3.
- When using angr (if available):
```python
import angr, claripy
p = angr.Project('./chall', auto_load_libs=False)
st = p.factory.entry_state()
sm = p.factory.simgr(st)
sm.explore(find=0x401234, avoid=0x401256)
print(sm.found[0].posix.dumps(0))
```
- If angr unavailable, use gdb to dump expected values at the comparison and invert the transform manually or via z3. On a Windows/MSYS host, run the ELF under `wsl -e ./chall` or analyze with `capstone` + `unicorn`.
- Long symbolic/fuzz runs exceed the 60s default: pass `timeout_sec=300` to `exec_shell` or launch in background and poll `artifacts/run.log`.

## 3. Build z3 Model
```python
from z3 import *
flag = [BitVec(f'c{i}', 8) for i in range(LEN)]
s = Solver()
for c in flag:
    s.add(c >= 0x20, c <= 0x7e)
# example: for each i, (flag[i] ^ key[i]) + 0x13 == target[i]
for i in range(LEN):
    s.add((flag[i] ^ key[i]) + 0x13 == target[i])
if s.check() == sat:
    m = s.model()
    print(bytes([m[c].as_long() for c in flag]))
```
- Use `BitVec` (8/16/32/64) with correct bit widths; mask after `*`/`+` if overflow is intended (`& 0xff`).
- For linear systems, `sympy` may be faster; for nonlinear/bitwise, z3.
- If check involves `strcmp` against a transformed buffer, solve for the transformed buffer then invert.
- For multi-stage checks, solve each stage sequentially and use output as next input.

## 4. Brute-Force / Side-Channel Shortcuts
- If check is byte-by-byte with early exit, use timing or `ltrace`/`gdb` breakpoints to recover one byte at a time (`strcmp`/`memcmp` breakpoint, inspect compared bytes).
- If only a few unknown bytes, brute-force locally; if hash-based, use dictionary/known-plaintext instead of z3.

## 5. Verify & Extract Flag
- Run the solved input against the binary/remote service; capture output and search for flag pattern.
- Save solver script to `artifacts/solve.py`; log the constraints/solution in `facts.jsonl` with evidence line. If the local binary cannot execute natively (`Exec format error` on Windows), run it via `wsl -e ./binary <input>` or `qemu-aarch64` for non-native architectures; as a last resort verify the constraint logic against the disassembled compare instead of executing.

## Pitfalls
- Wrong bit-width in z3 causes false UNSAT; verify with a known-good test vector.
- Do not over-constrain (e.g., printable ASCII only if binary accepts arbitrary bytes).
- Symbolic execution can explode on loops; bound input length and use `find`/`avoid` addresses from disassembly.
