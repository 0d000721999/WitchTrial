---
id: pwn/network-service
title: Remote Protocol Service Exploitation
domain: pwn
tags: [pwn, network, protocol, socket, pwntools, fuzzing, heap, overflow, format string, service]
triggers: [port, service, banner, protocol, socket, remote, daemon, command, help, menu, crash, connection reset]
summary: Reverse and exploit custom TCP/UDP binary services: capture transcripts, map the command grammar, fuzz length/edge fields, identify memory bugs, and build a remote exploit.
---
# Remote Protocol Service Exploitation

## 1. Establish a Scripted Session First
Never probe with one-shot `nc` pipelines only; build a reusable Python client that keeps a connection and logs every byte.
```python
from pwn import *
context.log_level = 'info'
io = remote(host, port, timeout=5)
io.sendline(b'HELP')          # also try: help, ?, MENU, LIST, VERSION
print(io.recv(timeout=2))
```
- Save transcripts to `artifacts/proto_*.log` and run `file`/`strings`/`readelf` on any local binary later.
- Determine line protocol (ASCII lines, prompts, `\r\n` vs `\n`, binary length prefix). Use `recvuntil(b':')` and explicit timeouts; avoid `recvrepeat` without timeout.

## 2. Map the Command Grammar & State
- Enumerate commands: `HELP/help/?`, unknown commands, case variants, commands with missing/extra arguments, `QUIT/EXIT`.
- For each command record: exact reply, state change, size limits, error format, whether state persists across connections.
- Common service commands to probe: `GET/SET/PUT/DUMP/LIST/READ/WRITE/STORE/LOAD/CHECK/CREATE/DELETE/EDIT/PING/HEARTBEAT/ECHO`.
- Write a small `class Client` with `send_cmd(cmd, wait=...)` returning text/binary; reuse it for every experiment.

## 3. Probe Boundaries & Memory Bugs
- Length fields: `0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 64, 255, 256, 1024, 4096, 65535`, negative values, `0xffffffff`, mismatched declared vs actual length.
- Format strings: send `%p.%x.%s.%n`, inspect whether echoed output contains stack/heap/libc addresses; then use `%N$p` to map offsets.
- Overflows: repeat a byte (`A`×N), cyclic pattern (`cyclic(N)`), and watch for crash, connection close, restart, truncated echo, or corrupted replies.
- On any echo/read-back (`DUMP`/`GET`), compare returned bytes to sent bytes: off-by-one, NUL truncation, stale heap data, or uninitialized memory are leak/overflow signals.
- Watch for command injection via filename/path/shell-like arguments; try `../`, `;id`, `$(id)` only if the service shells out.
- Use timeouts and reconnects; if a crash restarts the service, note whether ASLR/canary persists per connection.

## 4. Build the Exploit
- If a local copy is available (download endpoint, artifact, or provided file): run `pwn/elf-triage` and `pwn/stack-rop` / `pwn/heap-glibc` / `pwn/format-string` locally first.
- Remote-only: derive the primitive from protocol behavior:
  - leak libc/PIE/stack via a read/echo bug;
  - overwrite a return address, function pointer, command pointer, or heap metadata with the exact byte framing the protocol expects (watch binary endianness and length prefixes);
  - chain ret2libc / one_gadget / ORW (`pwn/srop-seccomp`) or call an internal win/secret function.
- Use pwntools `cyclic`, `ROP`, `flat`, `u64/u32`; handle partial writes and newline/NUL restrictions (`send` vs `sendline`).
- After shell/command execution, read flags immediately: `cat /flag* /app/flag* /root/flag* 2>/dev/null; env; find / -maxdepth 3 -iname '*flag*' 2>/dev/null`.
- Verify the exploit twice in fresh connections; save as `artifacts/exploit.py` and record offsets/leaks in `facts.jsonl`.

## 5. Efficiency Rules
- Batch probes in one Python script instead of one shell call per test; keep the connection when commands are stateful.
- Long fuzzing/brute-force runs: run with `timeout_sec=300` or in background (`nohup python3 artifacts/fuzz.py > artifacts/fuzz.log 2>&1 </dev/null &`) and poll the log.
- One hypothesis per script; record negative results as `dead_end` so you do not retry the same command.
