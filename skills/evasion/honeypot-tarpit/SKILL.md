---
id: evasion/honeypot-tarpit
title: Honeypot, Tarpit & Rate-Limit Detection
domain: evasion
tags: [honeypot, tarpit, canary, rate-limit, decoy, detection, ip-ban, backoff, false-flag, logging]
triggers: [honeypot, tarpit, decoy, canary, rate-limit, 429, ban, slow, timeout, fake, trap]
summary: Recognize honeypots/decoys and tarpits, avoid wasting time or burning IP reputation, and manage rate limits/backoff safely.
---
# Honeypot, Tarpit & Rate-Limit Detection

## 1. Spot Honeypots / Decoys
- Too-good-to-be-true services: default banners (`SSH-2.0-OpenSSH_5.1`), huge open port ranges, anonymous admin panels, obvious fake flags (`flag{test}`, `flag{fake}`, `FLAG{decoy}`), or files named `DO_NOT_SUBMIT`.
- Inconsistent behavior: service accepts every credential, responds identically to all inputs, or returns canned errors.
- Check `/proc`/filesystem when you have shell: honeypot processes often have odd names/paths, no real users, or files under `/opt/honeypot`.
- Canary tokens: URLs/files/credentials designed to trigger alerts if used; do not submit them as flags. Verify format and context before `submit_result`.
- If a target is suspicious, record a `dead_end` fact with reason and move to a real target rather than spending the time slice.

## 2. Recognize Tarpits & Timeouts
- Tarpits accept connections but never send data or respond very slowly (e.g., port 80/22/25 open but no banner for >5-10s).
- Use short timeouts (`curl -m 5`, `socket.settimeout(1-2)`); if a host accepts TCP but times out on banner/HTTP, mark it `tarpit` and move on.
- Distinguish from slow services: try a second port/HTTP probe and check `nmap`/`nc -v` behavior; don't wait >10s per probe.
- In scans, set connect timeout 0.3-1s and retry once; tarpit ports will consume time otherwise.

## 3. Rate Limits & IP Bans
- Watch for 429/403/503, `Retry-After`, connection resets, or sudden timeouts after a burst.
- Back off exponentially (1s, 2s, 4s, 8s, 16s) and reduce concurrency to 1; respect `Retry-After`.
- If banned: pause, try `X-Forwarded-For`/`X-Real-IP` spoofing (only if app/WAF trusts it), alternate IPv6/port/protocol, or pivot through another internal host.
- Avoid brute-force spraying (passwords, directories, flag guesses); use targeted lists and stop after 2-3 failures per account to avoid lockout.
- Keep request logs (timestamp, endpoint, status) in `artifacts/` to understand limits and avoid repeating mistakes.

## 4. False Flags & Decoys
- Validate flag format against challenge hints/prefix (`flag{...}`, `CTF{...}`, or custom); beware base64/hex decoys that decode to `flag{fake}`.
- Check whether a candidate flag is referenced in challenge description or repeated in decoy files; submit only after verifying it came from a privileged/secret context.
- If `submit_result` returns `correct=false`, record the candidate as a dead_end and do not resubmit it.
- Do not waste `submit_result` calls on random strings; each wrong attempt may be logged/counted.

## 5. Operational Discipline
- Time-box suspicious hosts: max 2-3 probes, then move on; return later only with new evidence.
- Prefer known-good hosts with real service fingerprints; prioritize targets matching challenge category/description.
- Record honeypot/tarpit observations in `facts.jsonl` as `dead_end` with evidence line numbers, so later epochs skip them.
- When in doubt, verify with a harmless request (HTTP HEAD, SSH banner, TCP connect) before deeper exploitation.

## Pitfalls
- Don't assume every slow response is a tarpit; network latency/VPN can cause timeouts — retry once with a longer timeout.
- Honeypots may mimic real CVEs; check version/behavior consistency rather than blindly firing exploits.
- Rate-limit backoff must also apply to `submit_result` calls to avoid platform throttling.
