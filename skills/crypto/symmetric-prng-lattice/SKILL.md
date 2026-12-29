---
id: crypto/symmetric-prng-lattice
title: Symmetric, PRNG, Hash & Lattice Attacks
domain: crypto
tags: [crypto, aes, ecb, cbc, padding-oracle, stream, nonce-reuse, prng, lcg, mt19937, lwe, lattice, hash]
triggers: [aes, cbc, ecb, xor, keystream, nonce, lcg, random, mt19937, lwe, lattice, hash, length-extension]
summary: Attack AES block modes, stream/nonce reuse, weak PRNGs, hash constructions, and LWE/lattice challenges.
---
# Symmetric, PRNG, Hash & Lattice Attacks

## 1. Block Cipher Modes (AES)
- **ECB**: identical 16-byte plaintext blocks -> identical ciphertext blocks. Detect by encrypting repeated blocks; recover unknown bytes byte-by-byte by aligning across blocks (classic cut-and-paste).
- **CBC bit-flipping**: modifying `C_{i-1}` flips known bits in `P_i`; if no MAC, alter ciphertext to change plaintext (e.g., `role=user` -> `role=admin`).
- **CBC padding oracle**: if decrypt endpoint returns distinct errors/timing for bad padding, implement padding oracle attack:
  - Decrypt last block byte-by-byte by guessing `P_i` via `C_{i-1}` modifications; average 128 requests/byte, keep sequential.
  - Check status code, error text, or response length difference.
- **CTR/OFB/CFB nonce reuse**: same key+nonce -> `C1 ^ C2 = P1 ^ P2`; if one plaintext known, recover the other. Also recover keystream and encrypt arbitrary plaintext.
- **GCM nonce reuse**: leaks GHASH key and allows forgery; use known plaintext/ciphertext pairs.
- **IV static/predictable**: check if IV repeats across sessions; CBC with fixed IV + chosen prefix can confirm.

## 2. Stream Ciphers / XOR
- Reused one-time pad: XOR ciphertexts to eliminate key, use crib-dragging (`flag{`, known plaintext) to recover message.
- LFSR / custom stream: recover taps from known keystream, then decrypt.
- RC4 biases/related-key: only if challenge hints; usually simpler key reuse.

## 3. PRNG Attacks
- **LCG**: `x_{n+1} = (a*x_n + c) mod m`. Recover `m` from `gcd(t2 - t1, t3 - t2, ...)` (where `t_i = x_{i+1} - x_i`), then `a` and `c`; or solve with z3 if modulus unknown/small.
- **MT19937**: 624 consecutive 32-bit outputs -> untemper and clone state (implement tempering inverse in Python); Python `random` outputs 53-bit floats (`getrandbits(32)` twice) — recover 32-bit words accordingly.
- **Java `Random`**: 48-bit LCG; recover from two consecutive `nextInt` outputs via LLL/brute force.
- **Small seed / timestamp**: brute force seed space (`time.time()`, `os.urandom` not predictable).
- **Truncated outputs**: use z3 with bit-vectors on the state/seed.

## 4. Hash Attacks
- **Length extension** (MD5/SHA1/SHA256 with secret-prefix MAC): implement or use `hashpumpy` if installed (check `python -c "import hashpumpy"`); otherwise code SHA-256 padding manually.
- **Collision / weak hash**: MD5/SHA1 collision not practical to generate without tools; check for custom XOR/additive hash.
- **HMAC timing**: if comparison is not constant-time, timing oracle can leak MAC bytes.
- **Weak password hash**: crack with dictionary from challenge hints / `john` if available.

## 5. LWE / Lattice Basics
- Given samples `(A_i, b_i = <A_i, s> + e_i mod q)`, build the standard lattice:
  `[[q*I, 0], [A^T, I]]` or dual attack; use LLL/BKZ (check `fpylll`; else small dimension LLL in Python).
- For small dimension, solve with `z3` (`BitVec`/`Int` with modular constraints) or `sympy`.
- Check if `e` is tiny and dimension small enough for `fpylll` (if unavailable, use `z3` for dim <= ~40).
- Recover `s`, then decrypt flag ciphertext.

## 6. Deliver Flag
- Decrypt/recover plaintext, verify against challenge checker if provided, extract flag.
- Save script in `artifacts/solve.py`, record attack type and recovered plaintext in `facts.jsonl`.

## Pitfalls
- CBC padding oracle requests are numerous; script with retries and log progress; avoid parallel floods.
- Verify endianness and block size (8 vs 16 bytes) before implementing attacks.
- MT19937 recovery requires exact 624 outputs; partial outputs need z3 or more samples.
