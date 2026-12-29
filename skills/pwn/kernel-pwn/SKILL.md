---
id: pwn/kernel-pwn
title: Linux Kernel & Device Driver Exploitation
domain: pwn
tags: [pwn, kernel, module, ioctl, kheap, modprobe_path, commit_creds, kaslr, smep, smap, qemu]
triggers: [kernel, module, /dev, ioctl, proc, dmesg, kallsyms, oops, panic, qemu, initramfs]
summary: Triage kernel modules/devices, find memory-corruption primitives, and escalate to root via modprobe_path/commit_creds/ROP.
---
# Linux Kernel & Device Driver Exploitation

## 1. Recon in the Target
```bash
id; uname -a; cat /proc/version
ls -la /dev/ | head -n 50
lsmod; cat /proc/modules
cat /proc/kallsyms | head            # addresses may be 0 due to kptr_restrict
cat /proc/sys/kernel/kptr_restrict /proc/sys/kernel/dmesg_restrict
dmesg | tail -n 30
```
- Find the custom device/module (often `/dev/<name>`, a `.ko` file, or init script). If source or `.ko` is available, inspect with `objdump -d`, `readelf -s`, `strings`.
- If `run.sh`/`qemu` is provided, read it: kernel image, initramfs, SMEP/SMAP/KASLR flags (`-cpu ...+smep,+smap`, `nokaslr`), and how the module is loaded.

## 2. Identify the Primitive
Common module bugs: stack/heap overflow in `ioctl`/`write`, UAF on open/close, arbitrary free, OOB read/write, race, uninitialized stack leak, refcount bug.
- Enumerate ioctl commands from the module's `unlocked_ioctl` switch (`objdump -d` or source).
- Map object sizes: `kmalloc-32/64/96/128/256/512/1k/2k/4k`, `kmalloc-cg-*` (cgroup accounted, >=5.9), `msg_msg`, `pipe_buffer`, `seq_operations`, `tty_struct`, `sk_buff`.
- Test with a small harness (compile static C? check `which gcc`/`cc`; if absent, write Python using `ctypes` + `/dev` ioctl).

## 3. Leaks & KASLR Bypass
- Kernel pointers in `/proc/kallsyms` (if readable), `dmesg` oops, `/sys/kernel/notes`, or via heap leak (`seq_operations` function pointer, `tty_struct` ops).
- If KASLR enabled and no leak: use partial overwrite, `msg_msg` OOB read, or `userfaultfd`/race to leak.
- Verify base: `commit_creds` and `prepare_kernel_cred` offsets from `vmlinux` (if provided) or `System.map`.

## 4. Privilege Escalation Paths
### Preferred: data-only / modprobe_path
- Overwrite `modprobe_path` with a path to attacker script (`/tmp/x`), trigger unknown binary format (`execve` of a file with magic `\xff\xff\xff\xff`), script runs as root:
```bash
echo -e '#!/bin/sh\nchmod 777 /flag' > /tmp/x && chmod +x /tmp/x
echo -e '\xff\xff\xff\xff' > /tmp/trigger && chmod +x /tmp/trigger && /tmp/trigger
```
- Requires arbitrary write and knowing `modprobe_path` address (leak or KASLR off).

### ROP / function-pointer hijack
- Overwrite `seq_operations->start` / `tty_struct->ops` / `pipe_buffer->ops` with stack pivot gadget; disable SMEP/SMAP by ROP (`native_write_cr4`) or use kernel ROP to call `commit_creds(prepare_kernel_cred(NULL))`, then return to userland via `swapgs_restore_regs_and_return_to_usermode` (KPTI trampoline).
- If SMEP/SMAP disabled in qemu (`-cpu kvm64`), can jump to userland shellcode directly.

### Cross-cache / DirtyCred style
- UAF on `struct cred` or `file` object: spray `cred` via `fork()`/`setuid`, overlap and overwrite `uid`/`gid` to 0.

## 5. Kernel Heap Spray Cheatsheet
- `msg_msg`: `msgsnd`/`msgrcv` with `MSG_COPY` (CONFIG_CHECKPOINT_RESTORE) for OOB read; size classes `0x30..0x1000`.
- `pipe_buffer`: `pipe()` + `write()` allocates `page` + `pipe_buffer` array (16 * 40 bytes); useful for UAF/ROP.
- `seq_operations`: open `/proc/self/stat` etc.; contains 4 function pointers (32 bytes).
- `sk_buff` via socketpair; `tty_struct` via `/dev/ptmx`; `timerfd_ctx`.
- Use `userfaultfd` only if `vm.unprivileged_userfaultfd=1`; otherwise use FUSE (if `/dev/fuse` present) or `setxattr`/`msgsnd` race.

## 6. Deliver the Flag
- After root: `cat /flag; cat /root/flag; find / -maxdepth 3 -name '*flag*' 2>/dev/null`.
- If root shell is in qemu console, capture flag and submit; if remote TCP service, script the full exploit in Python (`pwntools`) and save under `artifacts/`.

## Pitfalls
- Check whether kernel panics on oops (`panic_on_oops=1`) — a bad address kills the VM; test offsets carefully.
- `commit_creds` signature changed in newer kernels (takes `struct cred *`); use `prepare_kernel_cred(NULL)` if available.
- Record kernel version, module name, KASLR/SMEP/SMAP state, and offsets in `facts.jsonl`.
