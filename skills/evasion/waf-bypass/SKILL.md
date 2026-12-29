---
id: evasion/waf-bypass
title: WAF Fingerprinting & Payload Evasion
domain: evasion
tags: [waf, bypass, evasion, sqli, xss, rce, encoding, hpp, chunked, unicode, rate-limit]
triggers: [waf, blocked, 403, 406, 429, firewall, cloudflare, modsecurity, filter, bypass, evasion]
summary: Fingerprint WAF behavior, reduce noise, and bypass filters with encoding, normalization, HTTP smuggling, and parameter pollution tricks.
---
# WAF Fingerprinting & Payload Evasion

## 1. Identify the WAF & Blocking Rule
```bash
curl -skI "$T/?x=1" | rg -i 'server|cf-ray|x-sucuri|akamai|cloudflare|mod_security|waf'
curl -sk "$T/?x=' OR 1=1--" -o artifacts/waf_block.txt -w '%{http_code}\n'
cat artifacts/waf_block.txt | head -n 40
```
- Compare responses for benign vs malicious payloads: status code (403/406/429), body text, headers, connection reset, or delay.
- Find which token triggers the block by testing one keyword at a time (`SELECT`, `UNION`, `<script>`, `../`, `cat`, `;`).
- Determine normalization: does the WAF decode URL encoding once/twice? Does it strip comments/whitespace? Test with harmless probes.

## 2. Encoding & Syntax Bypasses
- **URL encoding**: single (`%27`), double (`%2527`), mixed, UTF-8 overlong, fullwidth (`％`), Unicode homoglyphs.
- **Case/whitespace**: `SeLeCt`, `/**/`, `%0a`, `%0d`, `%09`, `%0b`, `%0c`, `+`, `%20`, parentheses `UNION(SELECT(...))`.
- **Keyword splitting**: `UN/**/ION`, `SEL/**/ECT`, `CHAR(0x73,0x65,0x6c,0x65,0x63,0x74)`, `CONCAT('se','lect')`.
- **Operator alternatives**: `=` -> `LIKE`/`REGEXP`/`BETWEEN`; `AND` -> `&&`/`&`; `OR` -> `||`; `'` -> `0x...` hex or `CHAR()`.
- **JSON/Content-Type tricks**: send `Content-Type: application/json` vs `application/x-www-form-urlencoded` vs `multipart/form-data`; duplicate keys; JSON unicode escapes (`\u0027`).
- **Path tricks**: `//`, `/./`, `/../`, `%2f`, `%2e%2e%2f`, `;` path params, double slash, case in path.
- **Header tricks**: `X-Forwarded-For: 127.0.0.1`, `X-Real-IP`, `X-Originating-IP`, `X-Forwarded-Host`, `X-Rewrite-URL`, `X-HTTP-Method-Override`; some WAFs trust these for allowlisting.
- **HTTP/1.1 obfuscation**: `Transfer-Encoding: chunked` with split payload across chunks; duplicate `Content-Length`; `Content-Type` with weird boundary; HTTP/2 vs HTTP/1.1.

## 3. Parameter Pollution & Context Shifting
- HPP: `?id=1&id=' UNION SELECT...` (app uses last, WAF checks first) or vice versa.
- Split payload across parameters that get concatenated (`?a=UN&b=ION`), or across cookies/headers.
- Use alternate parameter names (case, array `id[]`, `id[0]`) and nested JSON.
- For XSS: event handlers without `script`, `onerror`, `svg/onload`, template literals, `javascript:` with whitespace/entities (`&#x6a;avascript:`), DOM sinks.
- For RCE: `${IFS}`, `$@`, `$'...'`, wildcards, `base64 -d | sh`, `printf`/`echo` to file, `perl -e`, `python3 -c`.
- For SQLi: use time-based/boolean blind when UNION keywords blocked; use `CAST`/`CONVERT` error extraction.

## 4. Rate Limiting & IP Bans
- Back off on 429/403: exponential sleep (1s, 2s, 4s, 8s), reduce concurrency to 1-2, rotate `X-Forwarded-For` only if app trusts it.
- Check `Retry-After` header; respect it to avoid longer bans.
- Cache/proxy behavior: use unique query params to bypass caches, but keep prefix stable for cache poisoning tests.
- If IP is banned, try `X-Forwarded-For`/`X-Real-IP` spoofing, IPv6, or alternate port/protocol (HTTP/HTTPS) if in scope.

## 5. Verify Bypass
- Confirm the payload actually reached the backend (different error/response, time delay, or extracted data), not just "not 403".
- Keep a log of blocked vs allowed payload variants in `artifacts/waf_matrix.md`; record the winning payload in `facts.jsonl`.
- Do not brute-force hundreds of variants blindly; change one dimension at a time.

## Pitfalls
- Over-encoding can break the backend parser (double decode only if app decodes twice).
- WAF may block on response content or session behavior, not just request payload.
- Some 403s are application auth errors; check response body/headers before blaming WAF.
