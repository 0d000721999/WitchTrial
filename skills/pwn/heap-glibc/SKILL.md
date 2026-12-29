---
id: pwn/heap-glibc
title: glibc Heap Exploitation (Tcache/Fastbin/Unsorted/FSOP)
domain: pwn
tags: [pwn, heap, glibc, tcache, fastbin, unsorted-bin, uaf, double-free, safe-linking, fsop, large-bin]
triggers: [malloc, free, chunk, heap, tcache, double free, uaf, edit, note, alloc, glibc]
summary: Identify glibc version and heap bug class, exploit tcache/fastbin/unsorted bins, leak libc/heap, and hijack control flow.
---
# glibc Heap Exploitation

## 1. Fingerprint & Identify Bug
- Get libc version: provided `libc.so.6` (`strings | rg 'GNU C Library'`) or leak (`__libc_start_main` / unsorted bin pointer). `ldd --version` gives host glibc.
- Run with `GLIBC_TUNABLES=glibc.malloc.tcache_count=0` to disable tcache if it obstructs fastbin/unsorted paths (only if env allowed).
- Common menu bugs: UAF (edit after free), double free, off-by-one/null (chunk overlap), OOB write, large size input, tcache dup.
- Record `libc`, `tcache_count` (7 by default), and heap leak sources in `facts.jsonl`.

## 2. Leak Primitives
- **Heap leak**: tcache `fd` pointer (safe-linked: `next ^ (chunk_addr >> 12)`); on glibc >=2.32 a freed single tcache chunk stores `heap_addr >> 12`. Leak via UAF read.
- **Libc leak**: free a chunk > tcache max (0x410+) into unsorted bin, then read its `fd`/`bk` (`main_arena+96`). Or free into unsorted then allocate back and read. Also large bin attack leaks.
- **PIE leak**: overwrite stdout/use `%p` if available, or leak `_IO_2_1_stdout_` vtable after libc base.
- Compute: `libc_base = leak - (main_arena+96 offset)`; verify with `readelf -sW libc.so.6 | rg '__malloc_hook|system|_IO_2_1_stdout_|environ'`.

## 3. Exploitation by Glibc Version
### glibc < 2.32 (no safe-linking, hooks present)
- **tcache poisoning**: UAF write `fd = target`; two mallocs -> target returned. Overwrite `__free_hook` with `system`, then free chunk containing `/bin/sh`.
- **fastbin dup**: double-free A,B,A; malloc returns A twice; poison `fd` to `__malloc_hook-0x23` (fake chunk with size 0x7f), write one_gadget.
- **House of Force**: overwrite top chunk size to `-1`, malloc to target (`__malloc_hook` etc.).

### glibc >= 2.32 (safe-linking, hooks removed in 2.34)
- Safe-linking: `protected = ptr ^ (chunk_addr >> 12)`. To poison `fd`, write `target ^ (chunk_addr >> 12)` — requires heap leak.
- `__free_hook`/`__malloc_hook` removed in glibc 2.34+; target **FSOP** (`_IO_2_1_stdout_`, `_IO_list_all`), `exit_funcs` (`__run_exit_handlers`), `__printf_function_table`/`__printf_arginfo_table`, or `environ`/stack ROP.
- **Tcache stashing unlink / large bin attack**: write heap/libc pointers into arbitrary address (e.g., `_IO_list_all`) using unsorted/large bin `bk_nextsize`.
- **House of Apple 2**: overwrite `_IO_list_all` -> fake `_IO_FILE_plus` with `_wide_data` vtable to call `system("/bin/sh")` on exit/flush.
- **House of Botcake / tcache dup via double free** (2.31+ tcache key check bypass by filling tcache then double-free into fastbin).

## 4. FSOP Quick Reference (glibc 2.35+)
- Leak `_IO_2_1_stdout_` -> libc base; overwrite `_IO_2_1_stdout_` fields (`_flags`, `_IO_write_base`, `_IO_write_ptr`) for arbitrary read/leak.
- For RCE, overwrite `_IO_list_all` with fake file in heap; set vtable to `_IO_wfile_jumps` and craft `_wide_data` -> `_wide_vtable->__doallocate = system`, with `_IO_write_ptr` pointing to `/bin/sh`.

## 5. Practical Workflow
1. Identify alloc/free/edit/show primitives and index limits.
2. Confirm leak -> compute bases -> build final arbitrary write -> hijack control (hook/FSOP/ROP).
3. Test locally with `LD_PRELOAD=./libc.so.6 ./chall`; use `pwndbg`/`gdb` to inspect `heap`, `bins`, `tcachebins` if available (`gdb -q -ex 'heap'`).
4. Send exploit remote, catch shell, read `/flag`.

## Pitfalls
- Safe-linking applies to tcache AND fastbin `fd` on glibc >=2.32; unsorted bin `bk` is not encoded.
- Check `tcache_count`/`tcache_max` in libc; some challenges patch it.
- Avoid `malloc` of size 0 or huge sizes unless intended.
- Always log libc version, offsets, and final exploit script path in `facts.jsonl`.
