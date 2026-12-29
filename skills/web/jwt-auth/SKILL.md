---
id: web/jwt-auth
title: JWT, OAuth & Authentication Logic Flaws
domain: web
tags: [jwt, oauth, oidc, session, cookie, alg-none, kid, jku, auth, idor, password-reset]
triggers: [jwt, token, bearer, eyJ, cookie, session, login, oauth, admin, 401, 403, role]
summary: Decode and attack JWT/OAuth/session mechanisms, bypass auth checks, and escalate to admin or account takeover.
---
# JWT, OAuth & Authentication Logic Flaws

## 1. Decode & Inspect
```bash
TOKEN='eyJ...'
echo "$TOKEN" | cut -d. -f1 | base64 -d 2>/dev/null; echo
echo "$TOKEN" | cut -d. -f2 | base64 -d 2>/dev/null; echo
```
Look for: `alg`, `kid`, `jku`, `x5u`, `role`/`admin`/`is_staff`, `sub`, `exp`, `iss`, `aud`, `jti`, custom claims.
Check if the app validates signature at all: change `role` to `admin` and re-encode without resigning (`alg` unchanged, signature blank/garbage) and retry.

## 2. JWT Attack Matrix
- **alg=none**: set header `{"alg":"none","typ":"JWT"}`, empty signature. Variants: `None`, `NONE`, `nOnE`, trailing `=`.
- **RS256 -> HS256 confusion**: if server exposes public key (JWKS or `/public.pem`), sign with HMAC-SHA256 using the public key bytes as secret.
- **Weak HMAC secret**: crack offline with `hashcat`/`john` or Python dictionary from challenge hints (`secret`, `changeme`, app name).
- **kid injection**: `kid` used in file path (`../../../../dev/null`) or SQL (`kid' UNION SELECT 'secret'-- -`), or command injection.
- **jku / x5u**: point to attacker-hosted JWKS URL if server fetches it without allowlist.
- **JWK header injection**: embed `jwk` with attacker key if library trusts token header (`jku`/`jwk` confusion).
- **Claim tampering**: `role`, `is_admin`, `user_id`, `tenant_id`, `exp` (check expiration enforcement), `aud`.

Helper to craft tokens in Python (no external JWT lib needed):
```python
import base64, json, hmac, hashlib
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
h = b64(json.dumps({"alg":"HS256","typ":"JWT"}).encode())
p = b64(json.dumps({"sub":"admin","role":"admin","exp":9999999999}).encode())
sig = b64(hmac.new(b"secret", f"{h}.{p}".encode(), hashlib.sha256).digest())
print(f"{h}.{p}.{sig}")
```

## 3. OAuth / OIDC / SSO
- `redirect_uri` bypass: `https://app/callback@evil`, `https://evil/app`, path traversal, open redirect chaining.
- Missing `state` -> CSRF login; `response_type=token` leaking token in fragment/Referer.
- `scope` escalation (`admin`, `openid profile email`), `client_id` confusion, `id_token` audience/issuer not validated.
- Try `alg=none` on OIDC id_token; JWKS key confusion.

## 4. Session & Auth Logic
- Cookie tampering: base64/JSON session blobs, Flask session forging with leaked `SECRET_KEY`, PHP loose comparison (`0e...` magic hashes).
- Password reset: host header poisoning, token leakage in Referer, predictable/expired token reuse, response manipulation.
- IDOR/BOLA: change `user_id`/`account_id` in API calls; test `GET /api/users/<id>` sequential IDs.
- Mass assignment: add `role=admin`, `is_admin=true`, `verified=true` to profile update.
- 2FA bypass: response manipulation, code reuse, brute force without lockout, backup code leakage.

## 5. Escalation & Multi-Flag
- After admin: inspect admin APIs, feature flags, user exports, audit logs, config endpoints for flags.
- Check JWT claims/headers for additional tenants/namespaces containing other flags.

## Pitfalls
- Always test with a fresh token and record the original `role`/`sub` to avoid locking your own account.
- Signature verification may happen only on some endpoints — test each privileged route.
- Record the working token/payload and exact endpoint in `facts.jsonl` with `episodes.log` evidence.
