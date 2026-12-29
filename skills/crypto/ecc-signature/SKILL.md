---
id: crypto/ecc-signature
title: ECC, ECDSA/DSA & Signature Attacks
domain: crypto
tags: [crypto, ecc, ecdsa, dsa, eddsa, nonce, lattice, invalid-curve, small-subgroup, signature]
triggers: [ecdsa, dsa, ecc, curve, nonce, k, r, s, signature, ed25519, secp256k1, private key]
summary: Exploit ECDSA/DSA nonce reuse or bias, invalid-curve/small-subgroup flaws, and signature verification bugs.
---
# ECC, ECDSA/DSA & Signature Attacks

## 1. Collect the Data
- Curve parameters (`p`, `a`, `b`, `G`, `n`), public key `Q`, signatures `(r, s)`, message hashes `z`, and any nonce-related leak.
- Check curve: `secp256k1`, `secp256r1` (P-256), `ed25519`, or custom. If custom, verify `G` on curve and order `n`.

## 2. ECDSA / DSA Nonce Reuse (classic)
If two signatures use the same nonce `k` (same `r`):
```python
# s1 = k^-1 (z1 + r*d) mod n ; s2 = k^-1 (z2 + r*d) mod n
k = ((z1 - z2) * pow(s1 - s2, -1, n)) % n
d = ((s1 * k - z1) * pow(r, -1, n)) % n
```
- Same `k` may appear across different messages/users; group signatures by `r`.
- DSA: same formula with subgroup order `q`; if `k` leaked directly, `d = (s*k - z) * r^-1 mod q`.
- Nonce = 0 or 1, or nonce = hash(message) -> trivial recovery.

## 3. Biased / Partial Nonce (HNP / Lattice)
- If nonce has known small bias (e.g., top bits zero, few LSBs leaked), collect enough signatures and solve Hidden Number Problem with LLL.
- Check `/opt/venv/bin/python -c "import fpylll"`; if absent, implement LLL for small dimension or use z3 for tiny bit-widths.
- Typical construction: `t_i = r_i * s_i^-1 mod n`, `u_i = z_i * s_i^-1 mod n`, equations `d*t_i - u_i = k_i` with small `k_i`; build lattice and recover `d`.
- Also check repeated `k` across ECDSA and EdDSA (EdDSA deterministic, but implementation bugs can reuse nonce).

## 4. Invalid Curve / Small Subgroup / Twist
- If server accepts attacker-supplied public keys/points without validation:
  - Send point on invalid curve (same `a`, different `b`) with small order; recover `d mod small_order` via shared-secret oracle, CRT across orders.
  - Twist attack: choose point on quadratic twist with small order; same approach.
- If server performs scalar multiplication with our point `P` and returns result, send `P` of low order and learn `d mod order(P)`.
- Small-subgroup on Curve25519: clamp/cofactor issues; recover `d mod l` via low-order points and CRT.

## 5. Signature Verification Bugs
- Check if `r,s` range validated (`1 <= r,s < n`); try `r=0`, `s=0`, `s = n - s`, `(r, s)` with `z=0`.
- Check whether public key is validated on curve; `Q = infinity` or `Q` on invalid curve.
- ECDSA `k` bias via timing? only if challenge provides timing oracle.
- EdDSA: check cofactor/order handling, `S` range validation (malleability), and whether `R` is checked on curve.
- JWT ES256 confusion -> see `web/jwt-auth`.

## 6. Recover Private Key / Flag
- With `d` recovered, decrypt any ECIES/ciphertext or sign a forged message/token required by the challenge.
- Verify recovered `d` against a known signature: `d*G == Q` (implement EC point multiplication in Python with `gmpy2`/`sympy`).
- Save script to `artifacts/solve.py`; record curve, recovered key, and flag in `facts.jsonl`.

## Pitfalls
- Hash truncation rules differ (ECDSA uses leftmost `bitlen(n)` bits of hash); match challenge convention.
- Ensure modular inverse exists; `gcd(s1-s2, n) != 1` can happen with composite `n`.
- Never confuse `k` with `d`; verify `d*G == Q`.
