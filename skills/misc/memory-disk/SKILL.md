---
id: misc/memory-disk
title: Memory & Disk Forensics
domain: misc
tags: [memory, volatility, volatility3, disk, image, ext4, ntfs, registry, deleted-files, linux, windows]
triggers: [mem, raw, vmem, dmp, disk, img, dd, vhd, memory, volatility, registry, deleted, filesystem]
summary: Analyze memory dumps and disk images to recover processes, credentials, deleted files, and flag artifacts.
---
# Memory & Disk Forensics

## 1. Identify the Image
```bash
file mem.raw disk.img
binwalk disk.img
strings -n 6 mem.raw | rg -i 'flag|password|secret|ctf' | head -n 40
```
- Memory: `.raw`, `.vmem`, `.mem`, `.dmp`, LiME/Windows crash dumps.
- Disk: `.dd`, `.img`, `.vhd`, `.qcow2`; check partition table with `fdisk -l` or `binwalk`.

## 2. Memory Analysis
If `vol` (Volatility3) is installed (`which vol` or `/opt/venv/bin/vol`):
```bash
vol -f mem.raw windows.info
vol -f mem.raw windows.pslist
vol -f mem.raw windows.cmdline
vol -f mem.raw windows.netscan
vol -f mem.raw windows.filescan | rg -i 'flag|txt|secret'
vol -f mem.raw windows.dumpfiles --virtaddr <addr>
vol -f mem.raw windows.hashdump     # SAM hashes
vol -f mem.raw windows.lsadump
vol -f mem.raw windows.clipboard
```
- Linux: `vol -f mem.raw linux.pslist`, `linux.bash` (bash history), `linux.envars`, `linux.filescan`, `linux.sysinfo`.
- If `vol` is unavailable: use `strings -a mem.raw | rg -i 'flag|password|user|token'`, and grep for flag pattern directly. Memory dumps often contain plaintext secrets.
- For Windows registry hives inside memory: locate `SYSTEM`/`SAM`/`NTUSER.DAT` signatures with `binwalk` or volatility `windows.registry.hivelist` / `printkey`.

## 3. Disk Image Analysis
- List partitions: `fdisk -l disk.img` (if available) or `parted`/`mmls` (may be absent); use `binwalk`/manual offset with `dd`:
```bash
binwalk disk.img
dd if=disk.img of=part.img bs=1 skip=<offset> count=<size>
file part.img
```
- Filesystem tools (`fls`, `icat` from sleuthkit) may be absent; use `debugfs` (e2fsprogs, likely installed) for ext4:
```bash
debugfs -R 'ls -l /' part.img
debugfs -R 'cat /root/flag.txt' part.img
debugfs -R 'lsdel' part.img       # deleted inodes
debugfs -R 'cat <inode>' part.img
```
- NTFS: mount via `ntfs-3g` if available; otherwise `strings -el` for UTF-16 strings and `binwalk`.
- Raw search: `rg -a -i 'flag|password|secret' part.img`; carve files with `binwalk -e`.
- Check `/etc/shadow`, SSH keys, `.bash_history`, cron jobs, web roots, Docker/container layers, SQLite DBs (`sqlite3 file .dump`).

## 4. Containers / Cloud Images
- Container image layers: `tar -tf image.tar`, `unzip`/`tar -xf`; check `etc/passwd`, `proc/1/environ`, `root/.bash_history`, `/flag`.
- Kubernetes secrets/etcd snapshots: strings + base64 decode.

## 5. Flag Extraction & Verification
- Search all recovered artifacts: `rg -a -o '[A-Za-z0-9_]{2,20}\{[^}]{4,200}\}' artifacts/`.
- Check memory for environment variables (`flag=...`) and command lines containing flag.
- Log image type, tool commands, and extracted flag path in `facts.jsonl`.

## Pitfalls
- Memory dumps are large; always redirect verbose output to `artifacts/` and filter with `rg`.
- Offsets for partitions can be sectors (512B) or bytes; verify with `file` after `dd`.
- Volatility profiles for Linux depend on kernel symbols; `windows.info` works best on Windows images.
