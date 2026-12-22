"""
What does going post-quantum cost? Classical against post-quantum:
primitives, a real TLS 1.3 handshake (OpenSSL 3.5+), and the v3 handshake.

    python -m benchmarks.pqc            # print
    python -m benchmarks.pqc --write    # also update docs/BENCHMARKS.md
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519

from src.qsc.channel import SessionReport
from src.qsc.v3 import SUITES, Policy, run_v3
from src.qsc.wire import PassiveTap, Wire

RUNS = 300


def us(fn, n=RUNS) -> float:
    """Median microseconds."""
    out = []
    for _ in range(n):
        t = time.perf_counter_ns(); fn(); out.append(time.perf_counter_ns() - t)
    return statistics.median(out) / 1000


def raw(pk) -> bytes:
    return pk.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def table(head, rows) -> str:
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
                     + ["| " + " | ".join(str(c) for c in r) + " |" for r in rows])


def key_exchange():
    rows = []
    a, b = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    bp = b.public_key()
    dh = us(lambda: a.exchange(bp))
    rows.append(["X25519", "no", 32, 32, f"{us(x25519.X25519PrivateKey.generate):.0f}", f"{dh:.0f}", f"{dh:.0f}"])
    for name, P in (("ML-KEM-768", mlkem.MLKEM768PrivateKey), ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)):
        dk = P.generate(); ek = dk.public_key(); _, ct = ek.encapsulate()
        rows.append([name, "yes", len(raw(ek)), len(ct), f"{us(P.generate):.0f}",
                     f"{us(ek.encapsulate):.0f}", f"{us(lambda: dk.decapsulate(ct)):.0f}"])
    return table(["Key exchange", "Quantum-safe", "Client sends (B)", "Server sends (B)", "Keygen (µs)",
                  "Encapsulate / DH (µs)", "Decapsulate / DH (µs)"], rows)


def signatures():
    m, rows = b"x" * 32, []
    e = ed25519.Ed25519PrivateKey.generate(); s = e.sign(m); p = e.public_key()
    rows.append(["Ed25519", "no", 32, len(s), f"{us(lambda: e.sign(m)):.0f}", f"{us(lambda: p.verify(s, m)):.0f}"])
    for name, P in (("ML-DSA-65", mldsa.MLDSA65PrivateKey), ("ML-DSA-87", mldsa.MLDSA87PrivateKey)):
        k = P.generate(); s = k.sign(m); p = k.public_key()
        rows.append([name, "yes", len(raw(p)), len(s), f"{us(lambda: k.sign(m)):.0f}", f"{us(lambda: p.verify(s, m)):.0f}"])
    return table(["Signature", "Quantum-safe", "Public key (B)", "Signature (B)", "Sign (µs)", "Verify (µs)"], rows)


def v3_handshake():
    rows = []
    for suite in SUITES.values():
        times = []
        for _ in range(30):
            w = Wire(PassiveTap()); rep = SessionReport(version="v3")
            t = time.perf_counter()
            run_v3([], w, rep, policy=Policy(suite=suite, qkd="off"))
            times.append(time.perf_counter() - t)
            assert not rep.aborted, rep.abort_reason
        size = sum(len(json.dumps(e["payload"])) for e in w.log)
        rows.append([f"`{suite.name}`", f"{size:,}", f"{statistics.median(times) * 1000:.1f}"])
    return table(["v3 suite", "Handshake, hex JSON (B)", "Time, both sides + identity keygen (ms)"], rows)


# ---- real TLS 1.3 ------------------------------------------------------------

def _openssl():
    exe = shutil.which("openssl")
    v = subprocess.run([exe, "version"], capture_output=True, text=True).stdout if exe else ""
    m = re.match(r"OpenSSL (\d+)\.(\d+)\.\S+", v)
    return (exe, m[0]) if m and (int(m[1]), int(m[2])) >= (3, 5) else (None, None)


def tls_handshake(exe, group, sig):
    """One self-signed certificate, server authentication only. Returns (client bytes, server bytes)."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        cfg = Path(d, "c.cnf")
        cfg.write_text("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3\n[dn]\nCN=localhost\n"
                       "[v3]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\n")
        subprocess.run([exe, "req", "-x509", "-newkey", *sig, "-nodes", "-config", str(cfg), "-days", "1",
                        "-keyout", "k.pem", "-out", "c.pem"], cwd=d, check=True, capture_output=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        srv = subprocess.Popen([exe, "s_server", "-accept", f"127.0.0.1:{port}", "-key", "k.pem", "-cert", "c.pem",
                                "-tls1_3", "-groups", group, "-www", "-num_tickets", "0"], cwd=d,
                               stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), 0.2).close(); break
                except OSError:
                    time.sleep(0.1)
            out = subprocess.run([exe, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-groups", group,
                                  "-CAfile", "c.pem", "-verify_return_error", "-servername", "localhost"],
                                 cwd=d, input="", capture_output=True, text=True, timeout=20)
        finally:
            srv.kill(); srv.wait()
        m = re.search(r"SSL handshake has read (\d+) bytes and written (\d+) bytes", out.stdout)
        if not m or "Verify return code: 0" not in out.stdout:
            raise RuntimeError(out.stdout[-800:] + out.stderr[-800:])
        return int(m[2]), int(m[1])


def tls():
    exe, version = _openssl()
    if not exe:
        return None, "_Skipped: needs OpenSSL 3.5 or newer on the PATH._"
    p256 = ("ec", "-pkeyopt", "ec_paramgen_curve:P-256")
    cases = [("Classical", "X25519", "ECDSA P-256", p256),
             ("Hybrid key exchange", "X25519MLKEM768", "ECDSA P-256", p256),
             ("Hybrid + post-quantum certificate", "X25519MLKEM768", "ML-DSA-65", ("ML-DSA-65",)),
             ("ML-KEM-1024 + ML-DSA-87", "MLKEM1024", "ML-DSA-87", ("ML-DSA-87",))]
    rows, base = [], None
    for label, group, signame, sig in cases:
        c, s = tls_handshake(exe, group, sig)
        base = base or c + s
        rows.append([label, group, signame, f"{c:,}", f"{s:,}", f"{c + s:,}", f"{(c + s) / base:.1f}x"])
    return version, table(["TLS 1.3", "Group", "Certificate", "Client sends (B)", "Server sends (B)", "Total (B)",
                           "vs classical"], rows)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--write", action="store_true"); a = ap.parse_args()
    ver, tls_table = tls()
    doc = f"""# Benchmarks: the cost of going post-quantum

Generated by `python -m benchmarks.pqc --write`. Python {platform.python_version()}, `cryptography` {cryptography.__version__}, {ver or 'no OpenSSL CLI'}, {platform.system()} {platform.machine()}. Times are medians on one laptop and include Python call overhead; sizes are measured, not quoted (an ECDSA certificate varies by a few bytes).

## Key exchange

{key_exchange()}

## Signatures

{signatures()}

## Real TLS 1.3 handshakes

Measured with OpenSSL's own client and server on localhost: one self-signed certificate, server authentication only. A real chain carries more certificates, so signature size matters more in practice.

{tls_table}

## Quatinit v3 handshake

Mutual authentication, QKD off. Sizes here are the simulator's hex-in-JSON messages. The TCP version (`src/qsc/net.py`) uses a binary encoding: 9,115 bytes for the default suite.

{v3_handshake()}
"""
    print(doc)
    if a.write:
        Path(__file__).resolve().parent.parent.joinpath("docs/BENCHMARKS.md").write_text(doc, encoding="utf-8")


if __name__ == "__main__":
    main()
