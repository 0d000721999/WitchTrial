---
id: intranet/multi-stage-playbook
title: Multi-Stage Penetration Playbook
domain: intranet
tags: [multi-stage, playbook, kill-chain, pivot, credential, orchestration, timebox, ledger, evidence]
triggers: [multi-stage, chain, stages, network, several hosts, internal, foothold, pivot, credential, lateral, topology]
summary: Orchestrate multi-hop penetration challenges with a compact topology ledger, one-shot parallel enumeration, time-boxed hops, and flag harvesting at every stage.
---
# Multi-Stage Penetration Playbook

## 1. Recognize & Plan
Signals: multiple `container_addr` entries, challenge text mentions network/hosts/domain/cloud, internal subnets in output, or a service only reachable through another host.
- Record all initial endpoints, hostnames, and provided credentials immediately in `facts.jsonl` (via `handoff`) and a concise `artifacts/topology.md`.
- Write a 4-6 stage plan: `Recon -> Foothold -> Internal Recon -> Pivot/Privesc -> Next Host / Final Flag`.
- Every flag found at any stage is submitted immediately; keep going until `remaining=0`.

## 2. Live Topology & Credential Ledger
After every discovery update (or batch at each stage boundary) record in `facts.jsonl`:
- **Hosts**: IP, hostname, role (web/db/DC/app/k8s), known ports/services.
- **Credentials**: username, secret/hash/key, scope/where found, tested hosts.
- **Tunnels**: pivot host, local port, target, status.
- **Dead ends**: host:port tried, exact error, why abandoned.
Use `kind=fact` for verified findings, `kind=intent` for hypotheses, `kind=dead_end` for ruled-out paths.

## 3. Efficiency Discipline (critical)
- **One-shot enumeration**: open one shell/webshell command and run a single Python script that scans subnets/ports/paths in parallel with short timeouts (0.2-0.5s per TCP connect). Do not loop `ping` serially or `sleep 30` waiting for background scans; poll with 2-5s sleeps at most, or write a bounded wait loop.
- **Never re-read state every step**: the bootstrap message already includes `HANDOFF_latest.md`, active facts, and artifact index. Do not run `ls`, `cat facts.jsonl`, or `tail episodes.log` unless verifying a specific value with targeted `rg`/`sed`.
- **Respect command timeouts**: scans/fuzzers/builds may exceed 60s. Pass `timeout_sec` (up to 300) or launch with `nohup ... > artifacts/<step>.log 2>&1 </dev/null &` and poll the log. Never wrap a 60s-killed command in `timeout 280` without raising `timeout_sec`.
- **Time-box each host/hypothesis**: if a host gives no response after one good probe, mark it unreachable and move on; revisit only with new network/credential information.
- **Reuse scripts**: keep working exploit/relay scripts in `artifacts/` (e.g. `rce.py`, `scan.py`, `pivot.py`) and invoke them repeatedly instead of re-typing long one-liners.
- **Parallel sweep template** (save to `artifacts/sweep.py` or run inline via `python3 -c` instead of serial loops; use `$WITCHTRIAL_WORDLISTS_DIR` when available):
  ```python
  import concurrent.futures, socket
  def probe(hp):
      h, p = hp
      try:
          with socket.create_connection((h, p), 0.3): return f"{h}:{p}"
      except OSError: return None
  targets = [(f"10.0.0.{i}", p) for i in range(1, 255) for p in (22, 80, 443, 3306, 6379, 8080)]
  with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
      print("\n".join(r for r in ex.map(probe, targets) if r))
  ```

## 4. Standard Stage Transitions
1. **Initial recon** (`intranet/recon-enum`): fingerprint provided web/services; check default creds, common paths, source leaks, and exposed ports/service banners. When a known product/version is identified, run `witchtrial-cve "<product>"` and replay the exact nuclei YAML with curl or a single `nuclei -duc -u http://TARGET -t <yaml>` before blind fuzzing.
2. **Foothold**: exploit web/binary/crypto bug to get command execution or file read. Immediately enumerate local configs, env, mounted secrets, SSH keys, DB creds, `/proc/1/environ`, and internal network interfaces/routes.
3. **Internal recon through foothold**: use the webshell/RCE to run one parallel TCP connect scan of internal subnets (gateway, host tables, DNS, `/etc/hosts`, `ip route`, ARP cache may already reveal targets). Identify DB/Redis/admin/OA/app hosts. Do not scan the internet or broad external ranges.
4. **Privilege escalation**: `intranet/linux-privesc` / `windows-privesc` if needed; harvest credentials and config files.
5. **Pivot / lateral**: `intranet/pivot-triage` + `intranet/lateral-movement`; reuse discovered DB/Redis/app/admin credentials against internal hosts. Prefer direct HTTP requests from the webshell/pivot (e.g. Python/curl inside compromised host) over building tunnels when only HTTP/DB is needed.
6. **Repeat** on each newly reached host, checking for flags at every stage and in every service.
7. **Cloud/K8s**: if metadata, Docker socket, or K8s token appears, switch to `cloud/*` and `intranet/container-escape`.

## 5. Evidence & Flag Hygiene
- Submit every verified flag immediately and track `correct_flag_count/total_flag_count` from `submit_result`.
- A challenge may hide flags in an earlier host, database, config, or admin panel; check each hop's filesystem/env/DB/admin before leaving.
- When switching strategy or pausing, call `handoff(status=progress, facts=[...], open_intents=[...], next_step="<exact command>")`; never rotate without persisting the next concrete action.
- If blocked, write a `dead_end` fact with exact error and try an alternate vector; avoid repeating the same failing command.

## Pitfalls
- Multi-stage challenges often carry several flags; stopping at the first flag loses most of the score.
- Test tunnel reachability step by step (pivot -> internal host -> internal port) before blaming an exploit.
- Avoid serial long sleeps and full /24 ping sweeps: use TCP connect with short timeouts and concurrency.
- Keep a single source of truth for IPs/ports/creds; do not rely on model memory across epoch rotations.
