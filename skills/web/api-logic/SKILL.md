---
id: web/api-logic
title: API Logic, IDOR, GraphQL & Race Conditions
domain: web
tags: [api, rest, graphql, idor, bola, bfla, mass-assignment, race-condition, business-logic, jwt]
triggers: [api, graphql, id, user, order, coupon, balance, transfer, race, parallel, admin, role]
summary: Exploit broken object/function authorization, GraphQL misconfigurations, mass assignment, and business-logic race conditions.
---
# API Logic, IDOR, GraphQL & Race Conditions

## 1. Map the API
- Pull OpenAPI/Swagger (`/openapi.json`, `/swagger.json`, `/docs`, `/redoc`), GraphQL schema (`/graphql` introspection), JS bundles, and mobile/API client strings.
- Collect all endpoints + methods + auth requirements into `facts.jsonl` as you discover them.
- Test both `/api/v1/...` and unversioned paths; check OPTIONS/HEAD for allowed methods.

## 2. IDOR / BOLA / BFLA
- With two accounts (or register two users), swap IDs/tokens across every object endpoint: `GET/PUT/DELETE /api/users/<id>`, `/orders/<id>`, `/files/<id>`, `/messages/<id>`.
- Try UUID/sequential IDs, numeric increment/decrement, and object references inside JSON (`{"user_id": 2}`).
- BFLA: call admin endpoints with normal user token (`/api/admin/users`, `/api/internal/...`); try method override headers.
- Check nested resources: `/api/users/1/orders/2` vs `/api/users/2/orders/2`.
- Try unauthenticated access by removing `Authorization` or using expired/invalid token; compare responses.

## 3. Mass Assignment & Parameter Pollution
- Add unexpected fields to create/update requests: `role=admin`, `is_admin=true`, `is_verified=true`, `balance=9999`, `credit=9999`, `permissions=["*"]`, `id=1`.
- Duplicate parameters (`role=user&role=admin`), JSON duplicate keys, `__proto__`/`constructor.prototype` (Node), `$set`/`$unset` (MongoDB).
- Try `X-HTTP-Method-Override`, `_method=PUT`, content-type switching (`application/x-www-form-urlencoded` vs JSON).

## 4. GraphQL Specific
- Introspection: `{"query":"{__schema{types{name fields{name type{name}}}}}"}`.
- Disable introspection via alias/field suggestion (`__typename`, GraphQL Voyager absent — use `curl`).
- Batch queries to bypass rate limits; aliases to brute force OTP.
- IDOR in node IDs (`globalId` base64 decode), mutations with hidden fields, `@include`/`@skip` bypass.
- Depth/complexity DoS only if needed for flag (avoid destructive load).

## 5. Business Logic & Race Conditions
- Coupon/refund/withdraw/transfer/points: send 10-50 concurrent requests with same token using Python `concurrent.futures` or `httpx.AsyncClient`.
- Single-packet attack (HTTP/2 multiplexing) if gateway serializes requests; otherwise parallel threads with tight timing.
- Negative amounts, zero quantity, integer overflow, currency mismatch, rounding errors.
- Workflow bypass: skip payment step by calling finalize endpoint directly; replay success callback; modify price in client request.
- Check coupon reuse across accounts, expired coupon acceptance, and stackable discounts.

## 6. Escalation to Flag
- Admin takeover -> admin dashboard/export/config endpoints.
- Check response headers, hidden fields, and debug error bodies for internal paths/secrets.
- If GraphQL returns schema, enumerate all mutations for flag-bearing actions.

## Pitfalls
- Keep concurrency moderate (10-30) to avoid crashing the target; capture status codes and balances before/after.
- Always use a fresh account for destructive tests and record evidence lines.
