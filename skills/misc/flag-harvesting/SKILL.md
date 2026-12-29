---
id: misc/flag-harvesting
title: Multi-Flag Enumeration & Hidden Flag Harvesting
domain: misc
tags: [flag, multi-flag, enumeration, hidden, env, database, logs, config, ports, admin]
triggers: [flag, flags, submit, progress, correct, remaining, multiple, hidden, second flag]
summary: Systematic checklist to find every flag in a multi-flag challenge and avoid stopping after the first accepted result.
---
# Multi-Flag Enumeration & Hidden Flag Harvesting

## 1. Track Progress Explicitly
- After every `submit_result`, read `correct_flag_count/total_flag_count` and `remaining` from the tool reply and record them in `facts.jsonl`.
- If `total > 1`, stay in multi-flag mode until `correct == total`. Never `handoff status=done` while `remaining > 0`.
- Note the exact flag format from the first hit (e.g. `flag{...}`, `CTF{...}`, or a custom prefix) and reuse it in searches.

## 2. Multi-Flag Execution Loop
1. **Baseline map**: enumerate every target endpoint (`container_addr`), service, port, web route, and reachable internal host before going deep; record in `facts.jsonl` / `artifacts/topology.md`.
2. **First flag**: exploit the most obvious path, submit with exact evidence, then immediately continue.
3. **After each accepted flag**: re-check the topology/ledger for unvisited hosts, accounts, services, databases, and admin functions; pick the next target.
4. **Forced pause**: if a slice expires, call `handoff(progress)` with the remaining flag targets in `open_intents` and a concrete `next_step`; resume from those notes instead of re-running initial recon.
5. **Final flag**: only when `remaining=0` may the challenge finish; verify progress and record `N/N`.

## 3. Where Flags Hide (check in order)
1. **Application responses / DB**: dump all tables (`users`, `secrets`, `flags`, `config`, `notes`); inspect `information_schema` / `sqlite_master`; check Redis keys, Mongo collections, ES indices.
2. **Filesystem after RCE/LFI**: `/flag`, `/flag.txt`, `/root/flag*`, `/home/*/flag*`, `/app/flag*`, `/var/www/flag*`, `/tmp/flag*`, `/proc/1/environ`, `.env`, configs, backups, git history, web roots.
3. **Environment & process**: `env`, `/proc/*/environ`, `ps auxww`, command lines, `/proc/self/cwd`, mounted secrets.
4. **Cloud metadata / secrets**: IMDS env vars, user-data, IAM credentials, Kubernetes secrets/SA tokens, mounted secret files (`/var/run/secrets/...`).
5. **Other services/ports**: scan the container/host and internal peers for extra ports (8080, 8000, 3000, 5000, 6379, 3306, 5432, 9200, 2375, 10250); check admin/internal vhosts.
6. **Hidden endpoints**: `/admin`, `/debug`, `/internal`, `/api/flag`, `/metrics`, `/health`, `/backup`, source maps, JS bundles, robots/sitemap, `.git`.
7. **Logs/artifacts**: web access/error logs, audit logs, mail spools, chat/notes, uploaded files, DB dumps, shell history.
8. **Decoys / staged flags**: some challenges split flags across stages or require privilege escalation/another tenant; do not submit obvious decoys as final.

## 4. Post-RCE Command Cheatsheet
```bash
cat /flag* /root/flag* /app/flag* /home/*/flag* 2>/dev/null
find / -maxdepth 4 -iname '*flag*' 2>/dev/null | head -n 50
rg -a -o '<known-prefix>\{[^}]{4,200}\}' /app /var/www /tmp /opt /etc 2>/dev/null | head -n 50
env | sort
cat /proc/1/environ | tr '\0' '\n' | sort
ss -lntup 2>/dev/null || netstat -lntup 2>/dev/null
```
- Use the flag regex that matches the discovered format; search binaries/configs with `rg -a` or `strings` if plain `rg` finds nothing.

## 5. Multi-Tenant / Multi-Host / Multi-Stage
- Check other users' objects via IDOR, SQLi dumps, or admin export; flags may belong to different tenants.
- For multi-host targets, repeat the checklist on EVERY reached host; each hop may hold a flag.
- Check admin panels, configs, backups, logs, database rows, mounted secrets, and home directories on each host before moving on.
- When resuming a suspended challenge, read `HANDOFF_latest.md` and `facts.jsonl` first; continue from recorded `open_intents`/`next_step` instead of starting over.

## Pitfalls
- Do not assume one challenge = one flag; multi-flag challenges are common in flagship benchmarks.
- Duplicate submissions are idempotent but waste steps; track which flags were accepted.
- Verify a found string matches the challenge format and context before submitting; avoid submitting decoy values repeatedly.
- Persist flag locations and next targets via `handoff` so a context rotation loses no progress.
