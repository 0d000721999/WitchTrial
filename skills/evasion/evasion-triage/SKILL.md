---
id: evasion/evasion-triage
title: Adversarial Evasion Triage & Bypass Selection
domain: evasion
tags: [evasion, triage, waf, filter, edr, av, anti-debug, sandbox, network, honeypot, bypass]
triggers: [evasion, bypass, blocked, waf, filter, detection, edr, av, anti-debug, sandbox, honeypot, rate-limit, 403, 429]
summary: Identify which defense layer is blocking you (WAF, app filter, AV/EDR, anti-analysis, network, honeypot) and select the right evasion skill.
---
# Adversarial Evasion Triage & Bypass Selection

## 1. Classify the Defense Layer
Before trying bypasses, determine what is blocking you:
- **WAF / gateway**: 403/406/429 with WAF headers (`cf-ray`, `x-sucuri`, `server: cloudflare`, ModSecurity), block page, or connection reset; benign requests pass.
- **Application filter**: custom error text ("illegal character", "forbidden"), input sanitized/stripped, or specific keywords rejected while other special chars work.
- **AV/EDR**: payload file quarantined, PowerShell/AMSI alert, process killed, Defender/EDR process present, script block logging.
- **Anti-debug / anti-VM**: binary exits silently under gdb/strace, detects hypervisor/sandbox, crashes only in analysis environment.
- **Network filter/IDS**: egress blocked except DNS/HTTPS, fragmented/rate-limited, timeouts on specific protocols.
- **Honeypot / tarpit**: too-good-to-be-true service, accepts everything, slow/no banner, fake flags, canary tokens.
- **Rate limit / IP ban**: 429 with `Retry-After`, sudden 403/timeouts after burst.

## 2. Route to the Right Skill
| Symptom | Skill |
| :--- | :--- |
| HTTP 403/406/429 on payloads, WAF fingerprint | `evasion/waf-bypass` |
| App strips/rejects chars, `disable_functions`, CSP, upload filter | `evasion/filter-bypass` |
| Defender/EDR/AMSI/ETW, payload quarantined | `evasion/edr-av-evasion` |
| Binary exits under debugger/VM, packed/obfuscated | `evasion/anti-analysis` + `reverse/obfuscation-vm` |
| Egress restrictions, need covert channel/tunnel | `evasion/network-evasion` |
| Suspicious decoy/tarpit, rate limits, IP bans | `evasion/honeypot-tarpit` |
| Multi-stage red-team chain needing evasion at each hop | `intranet/multi-stage-playbook` + relevant skill |

## 3. General Principles
- Change **one variable at a time**; keep a matrix of payload -> status -> body/behavior in `artifacts/` (e.g., `waf_matrix.md`).
- Always verify the payload reached the backend (different response/error/time/leak), not merely "no 403".
- Prefer low-noise, targeted payloads over large brute-force lists; respect rate limits with exponential backoff.
- Keep a working baseline payload/loader before adding obfuscation layers; test each layer independently.
- Never assume the same bypass works on another endpoint/parameter; check context (HTML/JS/SQL/command/file) and re-verify.

## 4. Minimal Diagnostic Commands
```bash
curl -skI "$T/" | rg -i 'server|cf-ray|x-cache|waf|via'
curl -sk "$T/?x=' OR 1=1--" -o artifacts/block.txt -w '%{http_code}\n'; head -n 20 artifacts/block.txt
ps aux | rg -i 'defender|falcon|sentinel|carbon|osquery|auditd|wazuh'   # Linux EDR check
# Windows: Get-MpComputerStatus / Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct
```

## 5. Evidence & Iteration
- Record defense type, exact blocking response, tested variants, and winning payload in `facts.jsonl` with `episodes.log:L<n>`.
- If bypass fails after 2-3 targeted attempts, switch attack vector (different vuln class/endpoint) instead of looping; log the dead end.
- Reuse proven bypasses across similar endpoints in the same challenge; check `facts.jsonl` before re-deriving.

## Pitfalls
- A 403 can be application auth/permission, not WAF; inspect body/headers and test a known-good endpoint.
- Over-encoding may break backend parsing; test single vs double decode.
- Rate limits apply to `submit_result` too — back off and avoid flag-guessing spam.
