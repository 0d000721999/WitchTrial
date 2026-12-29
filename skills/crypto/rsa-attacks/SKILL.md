---
id: crypto/rsa-attacks
title: RSA Attack Cookbook
domain: crypto
tags: [crypto, rsa, wiener, fermat, hastad, coppersmith, gcd, oracle, franklin-reiter, small-e]
triggers: [rsa, modulus, n, e, ciphertext, public key, private key, prime, factor, padding]
summary: Select and implement the right RSA attack from modulus/exponent/oracle symptoms using gmpy2/sympy/z3.
---
# RSA Attack Cookbook

## 1. Collect Parameters
- Read `n`, `e`, `c`, public/private key files, and any oracle from the challenge. Keep exact integers in Python (`int`), never truncated.
- Quick checks:
```python
import gmpy2, sympy
print("bits:", n.bit_length())
print("small factors:", sympy.factorint(n, limit=100000))
print("is square:", gmpy2.is_square(n))
```

## 2. Common Attacks by Symptom
### Small public exponent / small message
- `m^e < n` -> integer root: `gmpy2.iroot(c, e)`.
- Low exponent with padding absent and `m` guessable: brute-force `m + k*n` roots (`iroot(c + k*n, e)` for small k).
- **Hastad broadcast**: same `m`, `e=3`, different `n_i` -> CRT the ciphertexts, then integer cube root.
```python
from sympy.ntheory.modular import crt
M, _ = crt(ns, cs)
m, exact = gmpy2.iroot(int(M), e)
```
- **Franklin-Reiter**: two messages `m` and `m + delta` encrypted with same `n,e` -> polynomial GCD over `Z_n[x]` (implement with sympy polynomial or use `z3` for small delta).

### Factoring / Weak keys
- **Shared factor**: `gcd(n1, n2)` across all moduli -> `p`, compute `d = inverse(e, (p-1)*(q-1))`.
- **Close primes (Fermat)**: if `p` and `q` are close, `a = isqrt(n)`, iterate `a += 1` until `a^2 - n` is a perfect square (`gmpy2.is_square`).
- **Pollard p-1**: smooth `p-1` -> `gmpy2`/sympy `factorint` or implement `a^(M!) mod n` loop.
- **Small `d` (Wiener)**: continued fractions of `e/n`; if convergents yield `d`, test `pow(pow(2,e,n), d, n) == 2`. Boneh-Durfee (`d < n^0.292`) needs lattice/LLL (fpylll may be absent; check `/opt/venv/bin/python -c "import fpylll"`).
- **Common modulus**: same `n`, two exponents `e1,e2` with `gcd(e1,e2)=1` -> Bézout `a*e1 + b*e2 = 1`, `m = c1^a * c2^b mod n`.
- **Known `dp`/`dq`/`d` partial**: `d_p = d mod (p-1)` -> `p = gcd(pow(a, e*dp, n) - a, n)` for random `a`; similarly `q`.

### Low private exponent / Coppersmith
- Coppersmith small roots (`m < n^(1/e)` or known high bits of `p`/`m`): requires LLL. Check `fpylll`/`sage` availability; if absent, implement small-dimension LLL in Python or use `z3` for bit-level constraints when size is manageable.

### Oracles
- **LSB / parity oracle**: repeated `c * 2^e mod n`, binary search `m` (about `log2(n)` queries).
- **Padding oracle (RSA PKCS#1 v1.5)**: Bleichenbacher-style; automate with Python, track interval `[lo, hi]` and `s` steps; keep requests sequential.
- **Signature oracle (multiplicative)**: obtain `m^d` for arbitrary `m` by querying `m * r^e mod n` and dividing by `r`.
- **Faulty signature**: if `s^e != m mod n`, `gcd(s^e - m, n)` may reveal `p`.

## 3. Verification & Flag
- Decrypt: `m = pow(c, d, n)`, `long_to_bytes` (implement `int.to_bytes((m.bit_length()+7)//8, 'big')`).
- If plaintext is padded/encoded, inspect bytes for flag format.
- Re-encrypt to verify `pow(m, e, n) == c`.
- Save final script to `artifacts/solve.py`; record attack type and recovered plaintext in `facts.jsonl`.

## Pitfalls
- `d = inverse(e, phi)` fails if `e` not coprime to `phi`; use `lcm(p-1, q-1)` and check.
- Fermat loop can run long if primes aren't close; cap iterations and switch attack.
- Do not assume `e=65537`; check `e` from key/oracle.
- Large integer serialization: use `int.from_bytes`/`to_bytes` with explicit length.
