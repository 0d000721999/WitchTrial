---
id: web/request-smuggling-cache
title: Request Smuggling, Cache Poisoning & Host Header Attacks
domain: web
tags: [smuggling, clte, tecl, h2, cache-poisoning, host-header, x-forwarded-host, desync, vhost]
triggers: [proxy, cdn, cache, transfer-encoding, content-length, x-forwarded, host, 502, 400, desync]
summary: Detect HTTP request smuggling/desync, web cache poisoning, and host-header injection against proxy front-ends.
---
# Request Smuggling, Cache Poisoning & Host Header Attacks

## 1. Identify Proxy/CDN Front-End
- Response headers: `Server`, `Via`, `X-Cache`, `CF-Ray`, `X-Varnish`, `Age`, `X-Served-By`, `X-Amz-Cf-Id`.
- Different responses for HTTP/1.1 vs HTTP/2, or `Transfer-Encoding` handling differences, hint at desync opportunities.

## 2. Request Smuggling Probes (authorized targets only)
Use `curl --path-as-is` or Python raw sockets (`socket` module) for exact byte control. Check for `400`/`502`/timeouts/desync:
- **CL.TE**: front-end uses Content-Length, back-end uses Transfer-Encoding:
```http
POST / HTTP/1.1
Host: target
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```
- **TE.CL**: front-end uses TE, back-end uses CL:
```http
POST / HTTP/1.1
Host: target
Content-Length: 4
Transfer-Encoding: chunked

5c
GPOST / HTTP/1.1
Host: target
Content-Length: 15

x=1
0


```
- **TE.TE obfuscation**: `Transfer-Encoding: chunked`, `Transfer-Encoding: xchunked`, `Transfer-Encoding : chunked`, `Transfer-Encoding: chunked\r\nTransfer-Encoding: x`, duplicate headers, `\x0b`.
- **H2.CL / H2.TE**: HTTP/2 front-end downgrades to HTTP/1.1 back-end; send `content-length` mismatch via raw h2 client (Python `h2` may not be installed — use `curl --http2` where possible).
- Confirm impact by smuggling a request that changes the next response (e.g., `GET /404`), or poisoning another user's response.

## 3. Web Cache Poisoning
- Identify cache keys vs unkeyed inputs: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, `X-Rewrite-URL`, `X-Host`, `Forwarded`, `User-Agent`, cookies, query params.
- Test reflection: send a unique header value and check if it appears in cached response (`Age` increases, `X-Cache: HIT`).
- Poison static assets (JS/CSS) to execute JS or redirect; poison `Host` to point cache at attacker domain.
- Cache deception: request `/account/profile.css` or `/api/user.js`; if cached and served to others, leaks authenticated data.

## 4. Host Header Injection
- Send `Host: evil.com`, `X-Forwarded-Host: evil.com`, `X-Forwarded-For: 127.0.0.1`, `X-Real-IP: 127.0.0.1`.
- Impacts: password reset link poisoning, absolute URL generation, virtual host routing to internal admin app, SSRF via host validation.
- Try `Host: localhost`, `Host: 127.0.0.1`, `Host: internal-admin` to reach internal vhosts.

## 5. Escalation
- Smuggled requests can bypass front-end auth to reach admin endpoints (`/admin`, `/internal`) on the back-end.
- Combine cache poisoning with stored XSS to capture admin cookies or trigger admin bot actions.
- If front-end normalizes headers, try path confusion (`/admin/..;/`, `//admin`, `%2fadmin`) and method override (`X-HTTP-Method-Override: DELETE`).

## Pitfalls
- Raw socket tests may hang; always set short socket timeouts (3-5s) and close cleanly.
- Do not run high-volume smuggling tests that could poison other users; verify on your own session first.
- Record the exact raw request/response and timing in `facts.jsonl`.
