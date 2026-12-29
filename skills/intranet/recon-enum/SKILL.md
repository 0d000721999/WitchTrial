---
id: intranet/recon-enum
title: Internal Recon & Service Enumeration
domain: intranet
tags: [recon, enum, port-scan, nmap, dns, smb, ldap, snmp, nfs, redis, database, vhost]
triggers: [scan, port, service, internal, subnet, discovery, smb, ldap, snmp, nfs, banner, vhost]
summary: Discover live hosts, open ports, service banners, shares, and credentials on internal networks without relying on heavy scanners.
---
# Internal Recon & Service Enumeration

## 1. Host & Network Discovery
```bash
ip addr; ip route; cat /etc/hosts /etc/resolv.conf; arp -an 2>/dev/null
# check what scanners exist before choosing an approach
command -v nmap masscan nc socat python3
```
- **Prefer TCP connect discovery over ICMP ping** (ping is often blocked and a serial loop is slow). One Python script with concurrency and short timeouts:
```python
import socket, concurrent.futures
hosts = [f"10.0.0.{i}" for i in range(1, 255)]
ports = [21,22,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8000,8081,8443,9000,9200,27017]
def probe(hp):
    h, p = hp
    with socket.socket() as s:
        s.settimeout(0.3)
        if s.connect_ex((h, p)) == 0:
            return f"{h}:{p}"
    return None
with concurrent.futures.ThreadPoolExecutor(max_workers=256) as ex:
    for r in ex.map(probe, [(h, p) for h in hosts for p in ports]):
        if r: print(r, flush=True)
```
- Run from the foothold/webshell when possible (saves pivot setup). Save full results to `artifacts/scan.txt`.
- If `nmap` is installed: `nmap -sT -Pn -T4 --max-retries 1 -p- --min-rate 500 <target>` (connect scan works through SOCKS). For large scans set `timeout_sec` up to 300 or run in background (`nohup nmap ... > artifacts/nmap.log 2>&1 </dev/null &`) and poll; never busy-sleep for minutes.
- Discover routes first: `ip route`, `/proc/net/route`, `/etc/hosts` often reveal the exact internal subnet(s) and gateway; scan those ranges first.

## 2. Service Fingerprinting
```bash
curl -skI http://<host>:<port>/
curl -sk http://<host>:<port>/ | head -n 50
printf 'GET / HTTP/1.0\r\n\r\n' | nc -w 3 <host> <port>
```
- Check common admin/management ports: 8080, 8000, 8888, 3000, 9090, 9200, 2375, 10250, 10255, 8500, 2379, 15672, 5672, 11211.
- TLS services: `openssl s_client -connect host:port -servername host` (if openssl installed) to grab cert/CN/vhost hints.
- UDP quick checks (DNS/SNMP/NTP) if needed: `nc -u` or `snmpwalk` if available.

## 3. SMB / Windows
- `smbclient -L //<host> -N` (guest list), `smbclient //<host>/<share> -N` (if installed).
- Impacket tools in `/opt/venv/bin/`: `impacket-smbclient`, `impacket-smbexec`, `impacket-psexec`, `impacket-wmiexec`, `impacket-GetNPUsers`, `impacket-GetUserSPNs`, `impacket-secretsdump`, `impacket-ntlmrelayx`.
- Check SMB signing (`nmap --script smb2-security-mode` or impacket), null sessions, and readable shares for configs/backups.
- Enumerate users via RID cycling (`impacket-lookupsid domain/user:pass@host`) or LDAP.

## 4. LDAP / AD
- `ldapsearch` (if installed) or impacket `GetADUsers.py`:
```bash
ldapsearch -x -H ldap://<dc> -D '<user>@<domain>' -w '<pass>' -b 'DC=domain,DC=local' '(objectClass=user)' sAMAccountName
```
- Look for anonymous LDAP bind, `description` fields with passwords, and service accounts with SPN.

## 5. Databases & Caches
- Redis: `redis-cli -h <host> -p 6379 info`, `keys *`, `get <key>`, `config get dir`; unauth or weak password.
- MySQL: `mysql -h <host> -u root -p'' -e 'show databases;'`; check default creds and `FILE` privilege.
- PostgreSQL: `psql -h <host> -U postgres -c '\l'`; try trust auth.
- MongoDB (27017): `curl http://host:27017/` or Python `pymongo` if installed; check unauth.
- Elasticsearch (9200): `curl http://host:9200/_cat/indices?v`, `_search?q=flag`.

## 6. Web Vhost & Subdomain Enum
- Test `Host:` header variants against internal IPs (`Host: admin`, `Host: internal`, `Host: <domain>`).
- Check `/etc/hosts` and DNS zone transfers (`dig axfr @<dns> <domain>` if dig installed).
- Inspect TLS cert SANs for additional hostnames.

## Pitfalls
- Keep scan rate moderate (especially via pivots) to avoid IDS/rate limits; save results to `artifacts/` and record hosts/ports/credentials in the topology ledger (`facts.jsonl` via handoff).
- Verify open ports with a second probe (TCP connect can false-positive behind proxies).
- Do not scan broad external ranges; stay within the challenge network.
- Record every host/port/service/credential with evidence line numbers; use one batched recon script instead of many one-port shell calls.
