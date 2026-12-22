# Post-quantum design notes

Why v3 ([`src/qsc/v3.py`](../src/qsc/v3.py)) looks the way it does, which standards it follows, and what it does not claim.

## The threat

| Attacker | What they can do | What answers it |
|---|---|---|
| **Harvest now, decrypt later** | Record traffic today, decrypt it once a large quantum computer exists | ML-KEM in the key exchange. This is the urgent half: the data is already exposed |
| **Quantum impersonator** | Forge classical signatures in real time | ML-DSA identities. Less urgent: a forgery needs the machine to exist during the handshake |
| **Active network attacker** | Change, replay, reorder, reflect or downgrade messages | Signed transcript, Finished MACs, pinned suites, per-direction keys, replay window |
| **Future break of ML-KEM** | Mathematical or implementation flaw in a young algorithm | X25519 alongside it in the hybrid suite |

Symmetric cryptography needs little change: Grover's algorithm at best halves the exponent, which leaves AES-256 at about 128 bits.

## Suites

| Suite | Key exchange | Identity | When |
|---|---|---|---|
| `x25519mlkem768-mldsa65` (default) | X25519 + ML-KEM-768 | ML-DSA-65 | General use. Safe if either key exchange holds |
| `mlkem1024-mldsa87` | ML-KEM-1024 | ML-DSA-87 | Largest parameter sets, no classical part. Same KEM and signature sizes CNSA 2.0 asks for |

Both sides pin one suite. There is no negotiation, so there is nothing to downgrade; changing suite is a configuration change on both ends. The suite name is in the signed transcript and the handshake key labels.

The second suite is **not** a claim of CNSA 2.0 compliance: v3 uses SHA3-256 in its key schedule, where CNSA asks for SHA-384 or SHA-512.

## Decisions and trade-offs

| Decision | Why | Cost |
|---|---|---|
| Hybrid by default | ML-KEM is young; X25519 covers an unexpected break | 32 bytes each way and about 0.1 ms |
| ML-KEM secret first, then X25519 | The order TLS uses for `X25519MLKEM768`. NIST allows a combination to be validated when at least one input comes from an approved scheme | None |
| Transcript hashed into the keys | Binds the ciphertext, both shares and both identities to the result, so the combiner does not rest on concatenation alone | None |
| ML-DSA only, no dual signature | A signature only has to hold at the moment of the handshake, so there is no harvest-now risk to hedge | No fallback if ML-DSA breaks suddenly |
| Two signatures per session, not one per message | An ML-DSA-65 signature is 3,309 bytes; v2 signed every message and used three times the traffic | No per-message non-repudiation |
| Implicit rejection left as is | ML-KEM returns a random-looking secret for a bad ciphertext. The Finished MAC is what turns that into a clean abort | None |
| QKD is optional and never replaces ML-KEM | QKD needs an authenticated classical channel, special hardware and trusted relays over distance | Off: 19 kB per session. On: 387 kB |

## What the numbers say

From [BENCHMARKS.md](BENCHMARKS.md), measured with OpenSSL 3.5:

- A classical TLS 1.3 handshake is about 1.1 kB. **Hybrid key exchange makes it 3.3 kB. A post-quantum certificate makes it 11.7 kB.**
- Time is not the problem: ML-KEM-768 operations are in the same range as X25519. Bytes are.
- The hybrid client flight is about 1.5 kB, so the ClientHello can stop fitting in one packet, which has exposed bugs in some middleboxes.

So key exchange migrates first (urgent and cheap) and certificates later (less urgent and expensive).

## Standards

| Document | Used for |
|---|---|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM-768 and ML-KEM-1024 |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA-65 and ML-DSA-87 |
| [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) | Guidance on using KEMs and combining them |
| [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) | Timeline. The final version (October 2026) deprecates RSA, ECDSA, EdDSA and (EC)DH after 2030 and disallows them after 2035 |
| [RFC 10024](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) | `X25519MLKEM768` in TLS 1.3 |

The primitives come from [`cryptography`](https://cryptography.io), which wraps OpenSSL. Nothing here reimplements a lattice scheme.

## Not claimed

- **The design is machine-checked, the code is not.** [FORMAL.md](FORMAL.md) covers a symbolic model of the handshake. It assumes ideal primitives and says nothing about bugs in the Python.
- **Not FIPS validated.** The primitives match 200 of NIST's published ACVP vectors ([tests/test_nist_vectors.py](../tests/test_nist_vectors.py)), but validation is a formal process run by accredited labs. Two gaps: the library randomises encapsulation and signing, so their fixed-answer vectors cannot be replayed, and decapsulation vectors run through the OpenSSL command line because the library does not load expanded private keys. The OpenSSL tool and the Python library share a code lineage, so interop mainly tests encodings and usage.
- **No side-channel claims.** Python cannot offer constant-time guarantees or reliable key erasure.
- **No PKI.** Identity keys are pinned. The old key can sign in a new one, but there are no certificates and no revocation.
- **Not production software.** For real systems, use TLS 1.3 with `X25519MLKEM768`.
