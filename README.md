# Quatinit

[![Tests](https://github.com/MadSank/quatinit/actions/workflows/tests.yml/badge.svg)](https://github.com/MadSank/quatinit/actions/workflows/tests.yml)
[![Formal model](https://github.com/MadSank/quatinit/actions/workflows/formal.yml/badge.svg)](https://github.com/MadSank/quatinit/actions/workflows/formal.yml)

**A hybrid post-quantum secure channel, with the cost of going quantum-safe measured.** Quatinit runs a mutually authenticated handshake on NIST's post-quantum standards, ML-KEM (FIPS 203) and ML-DSA (FIPS 204), alongside X25519. A photon-level simulation of quantum key distribution can be mixed in as an optional extra key.

**Live demo:** [madsank.github.io/quatinit](https://madsank.github.io/quatinit/) · **Design notes:** [docs/PQC.md](docs/PQC.md) · **Benchmarks:** [docs/BENCHMARKS.md](docs/BENCHMARKS.md) · **Formal model:** [docs/FORMAL.md](docs/FORMAL.md) · **Review record:** [docs/HARDENING.md](docs/HARDENING.md)

## Why

Traffic recorded today can be decrypted later by a quantum computer, so key exchange has to change before that machine exists. NIST's final transition report ([IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), October 2026) deprecates RSA and elliptic-curve cryptography after 2030 and disallows it after 2035.

## What it costs

Real TLS 1.3 handshakes, measured with OpenSSL 3.5 (one certificate, server authentication):

| Handshake | Total bytes | vs classical |
|---|---|---|
| X25519 + ECDSA P-256 | 1,065 | 1.0x |
| **X25519MLKEM768** + ECDSA P-256 | 3,330 | 3.1x |
| **X25519MLKEM768 + ML-DSA-65** | 11,694 | 11.0x |
| **ML-KEM-1024 + ML-DSA-87** | 15,770 | 14.8x |

Key exchange is the urgent half and the cheap one. Signatures are where the bytes go, which is why the two migrate separately. Reproduce it with `python -m benchmarks.pqc`.

In time, on a 100 ms round trip with a normal two-certificate chain ([docs/NETWORK.md](docs/NETWORK.md)):

| Handshake | Median time |
|---|---|
| Classical | 202 ms |
| Hybrid key exchange | 202 ms |
| Hybrid key exchange + ML-DSA-65 certificates | 302 ms |

The extra 100 ms is one round trip: the certificates overflow TCP's first burst. Raising that limit brings it back to 202 ms.

## The channel (v3)

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    A->>B: hello: suite, nonce, X25519 share, ML-KEM public key
    B->>A: reply: nonce, X25519 share, ML-KEM ciphertext, ML-DSA signature, Finished MAC
    A->>B: finish: ML-DSA signature, Finished MAC
    Note over A,B: optional: mix in a BB84 key
    A->>B: AES-256-GCM records
    B->>A: AES-256-GCM records
```

- **Hybrid key exchange.** ML-KEM-768 and X25519 secrets both feed the key schedule, so the session holds if either one does.
- **Crypto-agility without downgrade.** Algorithms come from a named suite (`x25519mlkem768-mldsa65` or `mlkem1024-mldsa87`) pinned by both sides and bound into the signed transcript. Nothing is negotiated.
- **Transcript binding.** Both identities, both shares and the ciphertext are hashed into every signature, MAC and key.
- **Record layer.** Separate keys per direction, a per-message ratchet with a bounded skip window, replay rejection and length padding.
- **Optional QKD.** Decoy-state BB84 with error correction and privacy amplification, under an explicit policy: `required`, `preferred` or `off`. It adds to ML-KEM and never replaces it.

```python
from src.qsc.channel import run_session
from src.qsc.v3 import PURE_1024, Policy

report = run_session("v3", ["hello"], v3_policy=Policy(suite=PURE_1024, qkd="off"))
print(report.accepted, report.key_sources)      # ['hello'] ['mlkem1024']
```

## Try it between two machines

```bash
python -m quatinit keygen alice        # alice.key stays secret, alice.pub goes to Bob
python -m quatinit keygen bob
python -m quatinit listen  --key bob.key   --peer alice.pub
python -m quatinit connect --key alice.key --peer bob.pub 127.0.0.1      # in another terminal
```

Two separate processes, a real TCP socket and a 9.1 kB binary handshake ([src/qsc/net.py](src/qsc/net.py)). Malformed, oversized and stalled connections are refused, and a cut connection is reported instead of looking like a normal goodbye. To replace a key, run `python -m quatinit rotate alice.key alice2` and send Bob `alice2.rotation`; he accepts it with `python -m quatinit update alice.pub alice2.rotation`. The old key signs for the new one, and a used statement cannot be replayed.

To listen for other machines, add `--host 0.0.0.0` and compare fingerprints by phone first.

## What is proved

A [ProVerif](https://proverif.inria.fr) model of the v3 handshake runs on GitHub whenever the model or v3 changes, for any number of parallel sessions and an attacker who controls the network. Details and limits: [docs/FORMAL.md](docs/FORMAL.md).

| If the attacker also gets | Messages stay secret | Peers stay authenticated |
|---|---|---|
| A quantum computer and both identity keys, later | proved | |
| ...and both parties' memory, after the session | proved | |
| A break of X25519, from the start | proved | proved |
| A break of ML-KEM, from the start | proved | proved |
| Breaks of both, later (control) | **attack found**, as it should be | |

This covers the design with ideal primitives, not the Python code.

## How it got here

Each version fixed what review found wrong with the last. All findings, fixes and regression tests are in [docs/HARDENING.md](docs/HARDENING.md).

| Version | Design | Main lesson |
|---|---|---|
| **v0** | Signed packet, message in clear | Signing is not confidentiality |
| **v1** | BB84 key + AES-256-GCM | QKD without authentication, with a classical-only fallback, is not quantum-safe |
| **v2** | ML-KEM + X25519 + authenticated BB84 | Signing every message costs 3x the traffic; both directions shared one key |
| **v3** | Transcript-hashed handshake between two independent parties | **Recommended** |

## Tests

266 tests run on every push. They include 200 of NIST's own [ACVP vectors](tests/test_nist_vectors.py) for ML-KEM and ML-DSA: key generation, public-key checks, decapsulation (through the OpenSSL command line) and signature verification. [tests/test_pqc.py](tests/test_pqc.py) covers sizes, ML-KEM implicit rejection and public-key validation, suite pinning, and two-way interoperability with the OpenSSL command line.

## Quick start

```bash
git clone https://github.com/MadSank/quatinit
cd quatinit
python -m venv .venv
.venv/Scripts/pip install --require-hashes -r requirements.lock      # macOS/Linux: .venv/bin/pip
```

| Run | Command |
|---|---|
| Post-quantum chat | `python -m quatinit --help` |
| Send a message over the simulated network | `python -m redteam.sender --version v3 --msg "hello"` |
| Post-quantum benchmark | `python -m benchmarks.pqc` |
| Tests | `python -m pytest tests` |
| Quantum signature console | `streamlit run app.py` |

`requirements.lock` pins every package by hash, and CI installs from it. Python 3.13 and `cryptography` 50 or newer. OpenSSL 3.5 or newer on the PATH for the TLS benchmark and interop tests.

## Layout

```
quatinit.py     post-quantum chat between two machines
src/qsc/        the secure channel: v3 handshake and records, TCP transport, earlier versions, BB84 simulation
benchmarks/     classical vs post-quantum: primitives, TLS 1.3, v3
formal/         ProVerif model of the v3 handshake
tests/          post-quantum, protocol hardening and quantum simulation tests
docs/           PQC design notes, benchmarks, review record
redteam/        harness that scores a channel version against an adversary model
website/site/   the interactive demo
src/, docs/qds/ earlier research: Gottesman-Chuang quantum digital signatures on Qiskit Aer
```

## Limitations

- Research prototype. The handshake design is checked in a symbolic model, but the code is not verified, audited or FIPS validated; use TLS 1.3 with `X25519MLKEM768` for real systems.
- All quantum parts are simulated in Python and Qiskit Aer, and BB84 post-processing runs as one function for both parties.
- Identity keys are pinned files, with no certificates and no revocation. Rotation trusts the old key, so if that key is stolen, exchange fingerprints again instead.
- The TCP listener is for one conversation. Silent strangers do not hold up the peer, but it limits unfinished connections to 32 without telling addresses apart, and does a KEM and a signature for anyone who names the right identities, so a determined flood can still keep the peer out.
- Identity fingerprints cross the network in the clear, so an observer can tell which two identities are talking.
- The ratchet protects earlier messages if keys are stolen, not later ones; start a new session to recover.
- Private key files are readable only by their owner on Linux and macOS. On Windows they inherit the folder's permissions, so use `keygen --passphrase`.
- Python gives no constant-time or key-erasure guarantees.

## Licence

[MIT](LICENSE)
