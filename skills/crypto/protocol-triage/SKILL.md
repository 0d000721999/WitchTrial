---
id: crypto/protocol-triage
title: Cryptography & Math Triage
domain: crypto
tags: [crypto, rsa, ecc, aes, lwe, lattice, prng, z3, sympy, gmpy2, oracle, hash]
triggers: [rsa, modulus, prime, cipher, iv, nonce, padding, oracle, ecdsa, lcg, hash, encrypt, decrypt]
summary: Classify the cryptographic primitive and parameter flaw, then route to the matching attack skill with minimal Python verification.
---
# Cryptography & Math Triage

## 1. Inventory the Artifacts
- Read challenge description/script carefully; collect: modulus `n`, exponent `e`, ciphertext `c`, public key, oracle endpoints, outputs, IV/nonce, plaintext/ciphertext pairs, source code.
- Identify primitive: RSA / ECC / DSA / EdDSA / symmetric (AES/ChaCha/OTP) / hash / PRNG / LWE-lattice / custom.
- Save all constants in `facts.jsonl` (exact values, not approximations) and scripts in `artifacts/`.

## 2. Quick Classification
| Signal | Likely flaw | Skill |
| :--- | :--- | :--- |
| Small `e` (3), same msg to multiple `n` | Hastad broadcast | `crypto/rsa-attacks` |
| Shared `n`/factor between keys, close `p,q` | GCD/Fermat | `crypto/rsa-attacks` |
| Very large `e` or small `d` | Wiener/Boneh-Durfee | `crypto/rsa-attacks` |
| `c = m^e mod n`, small `m` | Small-message root | `crypto/rsa-attacks` |
| ECDSA/DSA signatures with nonce reuse/bias | Nonce attack | `crypto/ecc-signature` |
| Invalid curve / small subgroup | Curve checks | `crypto/ecc-signature` |
| Same keystream / reused nonce | Stream cipher reuse | `crypto/symmetric-prng-lattice` |
| ECB blocks, padding oracle | Mode attack | `crypto/symmetric-prng-lattice` |
| LCG/MT19937 outputs | State recovery | `crypto/symmetric-prng-lattice` |
| LWE samples `(A, As+e)` | Lattice/LLL | `crypto/symmetric-prng-lattice` |
| Custom equation | z3/sympy | `crypto/protocol-triage` (this) |

## 3. Fast Python Probes
```bash
/opt/venv/bin/python - <<'PY'
from math import gcd
import gmpy2
n1, n2 = 0, 0
print("gcd:", gcd(n1, n2))
PY
```
- Check `gcd(n1, n2)` across all given moduli; check `gmpy2.is_prime`, `iroot` for small `m`, `pow(m, e, n)`.
- Factor small `n` with sympy `factorint` or trial division if `n < 10^18`.
- Use `sympy.ntheory.modular.crt` for broadcast/CRT problems.
- Use `z3` for bit-vector constraints (e.g., unknown key bytes, custom PRNG).

## 4. Oracle-Based Challenges
- Pad/decrypt/verify oracles: automate with Python `requests`/`socket`, keep request count low, log each query/response summary.
- Padding oracle: see `crypto/symmetric-prng-lattice`.
- RSA signature oracle: multiplicative property `(m * r^e)^d = m^d * r mod n` to sign arbitrary values or forge.

## 5. Deliver Flag
- Decrypt/recover plaintext, extract flag (`rg -o '[A-Za-z0-9_]{2,20}\{[^}]{4,200}\}'`).
- Verify by re-encrypting or checking against provided validation script.
- Save final solve script to `artifacts/solve.py`; record constants and result in `facts.jsonl`.

## Pitfalls
- Never truncate large integers when copying (`n`, `c` can be 1024+ digits); read directly from files in Python.
- Check endianness/byte order (`int.from_bytes(..., 'big')` vs `'little'`).
- If an attack fails, verify assumptions with tiny synthetic examples first.
