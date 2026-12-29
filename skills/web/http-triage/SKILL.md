---
id: web/http-triage
title: HTTP Surface & Multi-Flag Triage
domain: web
tags: [http, curl, httpx, fingerprint, headers, cookies, robots, openapi, source-leak]
triggers: [http, https, web, url, port, login, api, 403, 404, 500, cookie, redirect]
summary: Fast HTTP fingerprinting, hidden endpoint discovery, JS/source leakage, and multi-flag enumeration via curl/httpx.
---
# HTTP Surface & Multi-Flag Triage

## 0. Normalize Targets First
- Target addresses may be multiple `IP:Port` pairs. Test each with both `http://` and `https://`.
- Save every response body/header into `artifacts/` when larger than a few KB; never re-fetch blindly.

```bash
T=http://<host>:<port>
curl -iskL -m 10 "$T/" | tee artifacts/root.txt
curl -skI -m 10 "$T/" | rg -i 'server|x-powered|location|set-cookie|via|x-'
```

## 1. Discovery Checklist
- Probe `/robots.txt`, `/sitemap.xml`, `/favicon.ico`, `/.well-known/security.txt`, `/health`, `/metrics`, `/debug`, `/env`, `/actuator`, `/swagger.json`, `/openapi.json`, `/api`, `/v1`, `/graphql`.
- Check backup/config leaks: `/.git/HEAD`, `/.env`, `/config.js`, `/app.js`, `/webpack.config.js`, `/*.map`, `/backup.zip`, `/Dockerfile`, `/package.json`, `/composer.json`, `/requirements.txt`.
- Compare HTTP status + body length + `Content-Type` for subtle differences (`200` vs `403` vs `302`).
- Pull all JS bundles and grep for secrets/routes: `rg -o '(/api/[A-Za-z0-9_/-]+|https?://[^"'"'"' ]+|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)' artifacts/*.js`.

## 2. Auth & Session Surface
- Decode cookies/JWT locally; note `HttpOnly`, `SameSite`, `Path`, `Domain`.
- Register/login with minimal credentials; check mass assignment (`role=admin`, `is_admin=true`).
- Try default creds only after fingerprinting the product (`admin:admin`, `admin:password`, `guest:guest`).

## 3. Multi-Flag Awareness
- A challenge may have >1 flag. After finding one flag, enumerate: env vars, config files, DB tables, hidden routes, admin panels, other service ports, container metadata, `/flag*`, and logs.
- Flag formats vary (`flag{...}`, `CTF{...}`, or a custom prefix); search extracted artifacts with `rg -o '[A-Za-z0-9_]{2,20}\{[^}]{4,200}\}'` and use the format observed in the challenge.

## 4. Tool Selection
- `curl`/Python `httpx` first; launch `browser-mcp` only for JS-heavy SPA or DOM-only behavior.
- When product/version/framework is identified, immediately run `witchtrial-cve "<product>"` or `witchtrial-cve CVE-YYYY-NNNNN`; read the matched YAML as a request sample and replay with curl/Python or a single `nuclei -duc -u http://TARGET -t <yaml>` (skill `web/cve-nuclei-repro`).
- Use `skillctl search` + `load` for the specific vuln class you observe (sqli/ssti/ssrf/jwt/etc.).

## Pitfalls
- Do not brute-force large wordlists before reading HTML/JS/config leaks.
- Normalize trailing slashes and virtual-host headers (`Host:`, `X-Forwarded-Host:`) — vhosts may expose extra apps.
- Record exact URLs, headers, and payloads in `episodes.log`/`facts.jsonl` so later epochs do not repeat probes.
