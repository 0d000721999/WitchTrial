---
id: misc/stego-archive
title: Steganography, Metadata & Archive Analysis
domain: misc
tags: [stego, image, audio, qr, exif, binwalk, steghide, zsteg, ffmpeg, zip, polyglot, lsb]
triggers: [png, jpg, jpeg, bmp, gif, wav, mp3, qr, image, audio, hidden, stego, archive, zip, metadata]
summary: Extract hidden data from images/audio/archives via metadata, LSB, binwalk, steghide, zbarimg, and ffmpeg.
---
# Steganography, Metadata & Archive Analysis

## 1. Baseline Checks
```bash
file <artifact>
exiftool -a -u -g1 <artifact>
binwalk <artifact>
strings -n 6 <artifact> | rg -i 'flag|password|secret|key|comment' | head
xxd <artifact> | head -n 20
```
- Check trailing data after image end (`IEND`/`FFD9`): `binwalk -e <artifact>` or Python split on marker and inspect remainder.
- Check comments (`exiftool -Comment`), EXIF fields, PNG chunks (`pngcheck` may be absent; use Python `struct` or `exiftool`), and appended zip.

## 2. Image Stego
- **LSB**: Python script to extract LSB of RGB channels (or alpha) and check bytes for `flag{`/zip header; try bit orders (LSB-first/MSB-first) and channel orders (R,G,B / B,G,R).
- **steghide** (JPEG/BMP/WAV; check `which steghide`):
```bash
steghide extract -sf img.jpg -p ""          # empty passphrase
steghide info img.jpg
```
- **zsteg** (PNG/BMP; if installed): `zsteg -a img.png | head -n 80`.
- **QR/barcode**: `zbarimg img.png` (if installed); if not, inspect with `binwalk`/strings; QR may contain flag or URL.
- **Polyglot**: `file` says PNG but also ZIP/PDF; `binwalk -e`, `unzip -l`, check for multiple magic bytes.
- **Palette/indexed PNG**: inspect palette LSBs and `tEXt`/`zTXt` chunks with Python.

## 3. Audio / Video
- `ffmpeg -i audio.wav -f null -` / `ffprobe` (if ffmpeg installed) for metadata and spectrogram hints.
- Extract audio as WAV then analyze LSB (16-bit PCM LSB) with Python; check Morse/DTMF/spectrogram images (`ffmpeg -i in.wav -lavfi showspectrumpic=s=1024x512 out.png` then view/extract text).
- Video: `ffmpeg -i video.mp4 -vn -acodec copy out.wav`; check subtitle/comment tracks (`ffprobe -show_streams -show_format`).
- Check `strings` for appended archives or base64.

## 4. Archives & Encodings
- `binwalk -e` for embedded zips/tars; `unzip -l`, `7z l` (if installed), `tar -tvf`.
- Nested encodings: base64 -> base32 -> hex -> ROT13; detect with `file`/`base64 -d` iteratively.
- Password-protected zip: `zip2john`/`john` if available; try filename/comment/hints as password.
- Check zip comments (`unzip -z`), extra fields, and duplicate filenames (zip confusion).

## 5. Flag Extraction
- Search all extracted output: `rg -a -o '[A-Za-z0-9_]{2,20}\{[^}]{4,200}\}' artifacts/`.
- If LSB yields non-text, try XOR single-byte key or zlib decompress.
- Record tool, payload path, and flag in `facts.jsonl`.

## Pitfalls
- Do not overwrite original artifacts; always write extracted files into `artifacts/stego/`.
- LSB extraction may need to skip the first N bytes (PNG header/IHDR) or handle row padding; check both raw bytes and pixel data.
- Try empty passphrase and common challenge hints (`steghide` default is empty).
