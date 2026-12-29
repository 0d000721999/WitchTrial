---
id: misc/pcap-traffic
title: PCAP & Network Traffic Analysis
domain: misc
tags: [pcap, pcapng, tshark, wireshark, http, dns, tls, usb, exfil, tcp-stream, credentials]
triggers: [pcap, pcapng, capture, traffic, tshark, http, dns, tcp, udp, tls, usb, exfil, network]
summary: Analyze PCAP/PCAPNG captures with tshark to recover credentials, exfiltrated data, HTTP objects, TLS keys, and USB HID input.
---
# PCAP & Network Traffic Analysis

## 1. Overview First
```bash
CAP=cap.pcap
tshark -r "$CAP" -q -z io,phs
tshark -r "$CAP" -q -z conv,tcp
tshark -r "$CAP" -T fields -e frame.number -e ip.src -e ip.dst -e _ws.col.Protocol -e _ws.col.Info | head -n 80
```
- Identify protocols (HTTP, DNS, SMB, FTP, SMTP, TLS, USB, ICMP, custom ports).
- List unique hosts/ports: `tshark -r "$CAP" -T fields -e ip.src -e tcp.dstport | sort -u`.

## 2. HTTP / Web Traffic
```bash
tshark -r "$CAP" -Y 'http.request' -T fields -e frame.number -e http.host -e http.request.uri -e http.user_agent
tshark -r "$CAP" -Y 'http' -T fields -e http.file_data | head
tshark -r "$CAP" --export-objects http,artifacts/http_objects
```
- Search exported objects for flag/credentials: `rg -a -i 'flag|password|token|secret' artifacts/http_objects`.
- Check POST bodies (`-Y 'http.request.method == POST' -T fields -e http.file_data`), basic auth headers, cookies.
- Follow streams: `tshark -r "$CAP" -q -z follow,tcp,ascii,<stream_index>` (get index from `-Y 'tcp.stream == N'`).

## 3. DNS / Exfil / Custom Protocols
- DNS queries: `tshark -r "$CAP" -Y 'dns' -T fields -e dns.qry.name | sort -u`; look for base32/base64 chunks, TXT records, long subdomains.
- Reassemble DNS exfil: concatenate query labels and decode (`base32 -d`, `base64 -d`).
- ICMP payloads: `tshark -r "$CAP" -Y 'icmp' -T fields -e data.data` (hex) -> `xxd -r -p`.
- Custom TCP/UDP: follow streams, inspect length prefixes/headers, write Python to parse.

## 4. TLS / Encrypted Traffic
- If `SSLKEYLOGFILE` or `server.key` provided:
```bash
tshark -r "$CAP" -o tls.keylog_file:keys.log -Y 'http' -T fields -e http.request.uri
tshark -r "$CAP" -o tls.keys_list:"<ip>,<port>,http,/path/server.key" -Y 'http'
```
- If RSA private key given, decrypt TLS; else look for downgraded/plaintext protocols, JA3 fingerprints, SNI, certificate metadata (`tshark -Y 'tls.handshake.extensions_server_name'`).

## 5. USB HID / Bluetooth / RF
- USB HID keyboard capture:
```bash
tshark -r "$CAP" -Y 'usb.capdata' -T fields -e usb.capdata
```
- Map HID usage codes to keystrokes with a small Python script (0x04..0x1d = a..z, 0x2c = space, etc.); ignore 0x00 key-release frames. Recover typed password/flag.
- Bluetooth/RF: use `tshark -Y 'btle'` or inspect raw bytes; check for pcapng with linktype USB (`-L`).

## 6. Credentials & Flag
- Search all stream text and exported objects: `rg -a -o '[A-Za-z0-9_]{2,20}\{[^}]{4,200}\}' artifacts/`.
- Check FTP/SMTP/POP3/IMAP/Telnet streams for plaintext credentials; SMB for file transfers (`--export-objects smb,artifacts/smb`).
- Record protocol, stream index, and extracted flag in `facts.jsonl`.

## Pitfalls
- Use `tshark -n` to avoid DNS resolution delays; add `-2` for two-pass reassembly when needed.
- Large captures: filter by `-Y` and save to `artifacts/`; don't dump `-V` to stdout.
- Check both directions of TCP streams; exfil may be in server responses.
