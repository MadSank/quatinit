"""
Prove (or refute) properties of the v3 handshake with ProVerif.

    python formal/run.py            # needs proverif on the PATH
    python formal/run.py harvest    # one scenario

Each scenario gives the attacker something extra and states the result we
expect. Controls are expected to FAIL: they show the model can find an attack.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
TIMEOUT = 300

PROPERTIES = {
    "m1": ("Alice's first message stays secret", "query attacker(m1)."),
    "m2": ("Alice's second message stays secret", "query attacker(m2)."),
    "r1": ("Bob's reply stays secret", "query attacker(r1)."),
    # Accepting means the peer ran this very handshake (same transcript, so same
    # identities, shares and suite), once per session
    "auth-bob": ("Alice accepts only the real Bob", """
query a: sigpk, b: sigpk, t: bitstring;
  inj-event(AliceAccepts(a, b, t)) ==> inj-event(BobReplies(b, a, t))."""),
    "auth-alice": ("Bob accepts only the real Alice", """
query a: sigpk, b: sigpk, t: bitstring;
  inj-event(BobAccepts(b, a, t)) ==> inj-event(AliceAccepts(a, b, t))."""),
    "same-key": ("Both sides hold the same key", """
query t: bitstring, k1: bitstring, k2: bitstring;
  event(AliceKey(t, k1)) && event(BobKey(t, k2)) ==> k1 = k2."""),
    # Same session, direction and position as sent, and received only once
    "records": ("Records cannot be forged, replayed or moved", """
query s: bitstring, d: bitstring, n: bitstring, m: bitstring;
  inj-event(Received(s, d, n, m)) ==> inj-event(Sent(s, d, n, m))."""),
    "kci-alice": ("P, as Alice, still accepts only the real Q", """
query t: bitstring;
  inj-event(AliceAccepts(sigpub(skP), sigpub(skQ), t)) ==> inj-event(BobReplies(sigpub(skQ), sigpub(skP), t))."""),
    "kci-bob": ("P, as Bob, still accepts only the real Q", """
query t: bitstring;
  inj-event(BobAccepts(sigpub(skP), sigpub(skQ), t)) ==> inj-event(AliceAccepts(sigpub(skQ), sigpub(skP), t))."""),
    "alice-stuck": ("Alice never gets a reply", "query event(AliceDone())."),
    "bob-stuck": ("Bob never gets the second message", "query event(BobDone())."),
}
SECRET = ["m1", "m2", "r1"]
EVERYTHING = SECRET + ["auth-bob", "auth-alice", "same-key", "records"]

# name: (what the attacker has, process, properties, expected result)
SCENARIOS = {
    "network": ("Control of the network", "Honest()", EVERYTHING, True),
    "later-keys": ("Network, then both identity keys",
                   "Honest() | (phase 1; LeakIdentities())", SECRET, True),
    "harvest": ("Network, then a quantum computer and both identity keys",
                "Honest() | (phase 1; QuantumComputer()) | (phase 1; LeakIdentities())", SECRET, True),
    "stolen-state": ("Network, then a quantum computer, both identity keys and both parties' memory",
                     "Honest() | (phase 1; QuantumComputer()) | (phase 1; LeakIdentities())", SECRET, True),
    "x25519-broken": ("Network, with X25519 broken all along", "Honest() | QuantumComputer()", EVERYTHING, True),
    "mlkem-broken": ("Network, with ML-KEM broken all along", "Honest() | KemBroken()", EVERYTHING, True),
    "own-key-stolen": ("Network and P's identity key", "Honest() | out(c, skP)", ["kci-alice", "kci-bob"], True),
    # ---- controls: these must fail ----
    "control-runs": ("Control: honest sessions", "Honest()", ["alice-stuck", "bob-stuck"], False),
    "control-peer-key": ("Control: network and Q's identity key", "Honest() | out(c, skQ)",
                         ["kci-alice", "kci-bob"], False),
    "control-both-broken": ("Control: X25519 and ML-KEM both broken later",
                            "Honest() | (phase 1; QuantumComputer()) | (phase 1; KemBroken())", SECRET, False),
    "control-old-state": ("Control: memory stolen, before the round 7 fix", "Honest()", SECRET, False),
}
KEEP = {"stolen-state": "steal", "control-old-state": "steal-old"}      # marked lines in v3.pvl


def model(name: str) -> str:
    out = []
    for line in (HERE / "v3.pvl").read_text(encoding="utf-8").splitlines():
        mark = re.search(r"\(\*@([\w-]+)\*\)", line)
        if not mark or mark[1] == KEEP.get(name):
            out.append(line)
    return "\n".join(out) + "\n"


def prove(name: str, prop: str) -> bool:
    has, process, _, want = SCENARIOS[name]
    label, query = PROPERTIES[prop]
    t = time.time()
    with tempfile.TemporaryDirectory() as d:
        Path(d, "v3.pvl").write_text(model(name), encoding="utf-8")
        Path(d, "main.pv").write_text(f"{query}\nprocess {process}\n", encoding="utf-8")
        try:
            r = subprocess.run(["proverif", "-lib", "v3.pvl", "main.pv"], cwd=d, capture_output=True, text=True,
                               timeout=TIMEOUT)
            summary = r.stdout.partition("Verification summary:")[2]
            m = re.search(r"^Query .*?(is true|is false|cannot be proved)\.", summary, re.M | re.S)
            result = m[1] if m else "error"
            if not m:
                print(r.stdout[-1500:], r.stderr[-1500:], file=sys.stderr)
        except subprocess.TimeoutExpired as e:
            result = "timed out"
            print((e.stdout or b"")[-250:].decode(errors="replace"), file=sys.stderr)
    ok = result == ("is true" if want else "is false")
    word = {"is true": "proved", "is false": "attack found"}.get(result, result)
    print(f"| {has} | {label} | {word}{'' if ok else ' **UNEXPECTED**'} | {time.time() - t:.1f} s |", flush=True)
    return ok


if __name__ == "__main__":
    names = sys.argv[1:] or list(SCENARIOS)
    print("| Attacker has | Property | Result | Time |\n|---|---|---|---|", flush=True)
    jobs = [(n, p) for n in names for p in SCENARIOS[n][2]]
    with ThreadPoolExecutor(max(1, (os.cpu_count() or 2) - 1)) as pool:
        ok = list(pool.map(lambda j: prove(*j), jobs))
    print(f"\n{sum(ok)} of {len(ok)} results as expected.")
    sys.exit(0 if all(ok) else 1)
