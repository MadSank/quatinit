# Formal model of the v3 handshake

[`formal/v3.pvl`](../formal/v3.pvl) describes the v3 handshake and its first records in [ProVerif](https://proverif.inria.fr), a tool that searches for attacks and, when it answers "proved", rules them out for **any number of parallel sessions**. [`formal/run.py`](../formal/run.py) runs every scenario and compares the answers with what we expect. It runs on GitHub whenever the model or `v3.py` changes.

## The setting

Two honest identities each play both roles, with each other and with keys the attacker makes up. The attacker reads, changes, drops, reorders and injects everything on the network. QKD is off, so nothing here depends on it.

## Results

| The attacker also has | Secrecy of all three messages | Authentication and matching keys | Records not forged, replayed or moved |
|---|---|---|---|
| Nothing more | proved | proved | proved |
| Both identity keys, after the session | proved | | |
| A quantum computer and both identity keys, after the session (harvest now, decrypt later) | proved | | |
| All of that, plus what both parties still hold in memory | proved | | |
| X25519 broken all along | proved | proved | proved |
| ML-KEM broken all along | proved | proved | proved |
| P's own identity key: can P be fooled about Q? | | proved | |

Blank means not asked. Authentication is per session: accepting means the peer ran that exact handshake, with the same identities, shares and suite, exactly once.

**Controls**, which must fail or the proofs mean nothing:

| Control | Result |
|---|---|
| Can honest sessions finish? | yes, both directions |
| X25519 **and** ML-KEM broken later | attack found |
| Q's identity key stolen: can P be fooled about Q? | attack found |
| Memory theft with the handshake secret still held, as v3 did before [review round 7](HARDENING.md) | attack found |

The last one is a real bug from this project. The model finds it in about two seconds.

## What this does not show

- **It is the design, not the code.** The model is written and kept in step with `v3.py` by hand. A change to the Python re-runs the model but cannot tell you they still match.
- **Primitives are perfect** unless a scenario breaks them. There are no probabilities, key sizes, side channels or weak randomness.
- **"Quantum computer" means it breaks X25519.** ML-KEM, ML-DSA, AES and SHA-3 are assumed to hold against it.
- **Details left out:** padding, lengths, invalid curve points, out-of-order delivery beyond two messages, the BB84 layer, and the `mlkem1024-mldsa87` suite as its own run. That suite has no X25519, and the "X25519 broken" scenario is close to it: the attacker learns the X25519 secret, so only ML-KEM protects the key.
- **One simplification.** The code hashes signatures and Finished MACs into the running transcript; the model checks them but leaves them out of later hashes, because ProVerif copies nested terms and the size explodes. The model therefore binds less than the code does.

## Run it

```bash
python formal/run.py              # every scenario; needs proverif 2.05 on the PATH
python formal/run.py harvest      # one scenario
```
