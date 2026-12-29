---
id: misc/forensics-triage
title: Forensics, PCAP & Archive Triage
domain: misc
tags: [misc, forensics, pcap, tshark, binwalk, exiftool, volatility, stego, archive, disk, logs]
triggers: [pcap, pcapng, png, jpg, zip, tar, memory, dump, disk, log, image, capture, evidence]
summary: Identify artifact type, extract embedded data/metadata, and route to PCAP, memory/disk, stego, or log analysis.
---
# Forensics, PCAP & Archive Triage

## 1. Identify the Artifact
```bash
file <artifact>
binwalk <artifact>
exiftool <artifact>
strings -n 6 <artifact> | head -n 60
```
- Check magic/extension mismatch (`file`), embedded archives (`binwalk`), and metadata (`exiftool`).
- Compute hashes and save a copy in `artifacts/`; never modify the original evidence file.

## 2. Route by Artifact Type
| Artifact | Next step | Skill |
| :--- | :--- | :--- |
| `.pcap`/`.pcapng` | `tshark -q -z io,phs` then streams | `misc/pcap-traffic` |
| Memory dump (`mem.raw`, `.vmem`, `.dmp`) | `vol -f mem.raw ...` | `misc/memory-disk` |
| Disk image (`*.dd`, `*.img`, `*.vhd`) | `fdisk -l`, `mmls`/`fls` absent; use `binwalk`/`strings` | `misc/memory-disk` |
| Image/audio/QR/archive | stego tools + `binwalk -e` | `misc/stego-archive` |
| Logs/text | `rg -i 'flag|error|login|token'` | here |
| Unknown binary | `strings`, `xxd`, `binwalk` | `reverse/binary-triage` |

## 3. Log & Text Analysis
```bash
rg -n -i 'flag|ctf|password|token|secret|admin|login|error' artifacts/ | head -n 100
```
- Parse structured logs (JSONL/CSV) with Python; check timestamps, IPs, user agents, status codes.
- Look for base64/hex blobs: `rg -o '[A-Za-z0-9+/=]{24,}' artifacts/ | while read b; do echo "$b" | base64 -d 2>/dev/null; done`.
- Decompress/deobfuscate: `gzip -d`, `xz -d`, `zlib.decompress` in Python, XOR with single-byte key brute force.

## 4. Archive Handling
- `binwalk -e <file>` extracts embedded archives/files (check `which binwalk`; if extraction fails, use `dd`/Python zipfile).
- Nested archives: repeat `file`/`binwalk` on extracted files.
- Password-protected zip: check `zip2john`/`john` if installed; try challenge-provided hints/wordlist; verify with `unzip -P`.
- Check zip comments, extra fields, and file order for hidden hints.

## 5. Flag Extraction Checklist
- Search all extracted content: `rg -a -o '[A-Za-z0-9_]{2,20}\{[^}]{4,200}\}' artifacts/`.
- Check deleted/hidden files, `Thumbs.db`, `.DS_Store`, git history, SQLite `sqlite3 db .dump`.
- Check environment/process data in memory dumps or container images (`/proc/1/environ`, `env`).

## Pitfalls
- Always use copies; extraction tools can overwrite files.
- Large outputs: write to `artifacts/` and grep; do not flood stdout.
- Record artifact type, tool used, and extracted flag path in `facts.jsonl`.
