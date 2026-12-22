"""
How long does a post-quantum TLS 1.3 handshake take on a real-looking network?

    sudo python -m benchmarks.network       # Linux, root, OpenSSL 3.5+, iproute2 and ethtool

Uses the kernel's own TCP over loopback, with netem adding delay and loss. The
time runs from opening the TCP connection to the client finishing TLS. The
server sends a leaf and an intermediate certificate, as websites do.

WARNING: this slows down the loopback interface while it runs. Use a throwaway
container or VM. .github/workflows/network.yml runs it in one.
"""
from __future__ import annotations

import json
import os
import platform
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

P256 = ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"]
CASES = {                               # name: (key exchange, certificate keys)
    "Classical (X25519, ECDSA)": ("X25519", P256),
    "Hybrid key (X25519MLKEM768, ECDSA)": ("X25519MLKEM768", P256),
    "Hybrid key + ML-DSA-65": ("X25519MLKEM768", ["ML-DSA-65"]),
    "ML-KEM-1024 + ML-DSA-87": ("MLKEM1024", ["ML-DSA-87"]),
}
# name: round trip (ms), loss (%), packets TCP may send before the first reply (Linux: 10), TCP_NODELAY.
# Web servers set TCP_NODELAY. The last two networks test why large certificates cost a round trip.
NETWORKS = [("20 ms", 20, 0, 10, 1), ("100 ms", 100, 0, 10, 1), ("100 ms, 1% loss", 100, 1, 10, 1),
            ("100 ms, 3% loss", 100, 3, 10, 1), ("100 ms, first burst 30 packets", 100, 0, 30, 1),
            ("same, without TCP_NODELAY", 100, 0, 30, 0)]
AT_ONCE = 16


def sh(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def make_chain(d, key):
    """root (trusted by the client) -> intermediate -> leaf"""
    Path(d, "ca.ext").write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
    Path(d, "leaf.ext").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n")
    alg, opts = key[0], key[1:]
    for name in ("root", "mid", "leaf"):
        sh("openssl", "genpkey", "-algorithm", alg, *opts, "-out", f"{name}.key", cwd=d)
        cn = "localhost" if name == "leaf" else name
        sh("openssl", "req", "-new", "-key", f"{name}.key", "-subj", f"/CN={cn}", "-out", f"{name}.csr", cwd=d)
        signer = ["-key", "root.key"] if name == "root" else \
            ["-CA", "root.pem", "-CAkey", "root.key"] if name == "mid" else ["-CA", "mid.pem", "-CAkey", "mid.key"]
        sh("openssl", "x509", "-req", "-in", f"{name}.csr", *signer, "-days", "2",
           "-extfile", "leaf.ext" if name == "leaf" else "ca.ext", "-out", f"{name}.pem", cwd=d)
    Path(d, "chain.pem").write_text(Path(d, "leaf.pem").read_text() + Path(d, "mid.pem").read_text())


def contexts(d):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(Path(d, "chain.pem"), Path(d, "leaf.key"))
    server.num_tickets = 0
    client = ssl.create_default_context(cafile=str(Path(d, "root.pem")))
    for c in (server, client):
        c.minimum_version = ssl.TLSVersion.TLSv1_3
    return client, server


def sizes(client, server):
    """Handshake bytes each way, measured in memory."""
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    c = client.wrap_bio(c_in, c_out, server_hostname="localhost")
    s = server.wrap_bio(s_in, s_out, server_side=True)
    up = down = 0
    for _ in range(6):
        for side in (c, s):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass
            if data := c_out.read():
                up += len(data)
                s_in.write(data)
            if data := s_out.read():
                down += len(data)
                c_in.write(data)
    assert c.version() == s.version() == "TLSv1.3"
    return up, down


def worker(d, samples, nodelay):
    """One case on the network as currently configured. Runs in its own process, because
    OpenSSL reads the key-exchange group from OPENSSL_CONF once."""
    client, server = contexts(d)
    listener = socket.create_server(("127.0.0.1", 0), backlog=128)

    def answer(sock):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, nodelay)
            with server.wrap_socket(sock, server_side=True) as s:
                s.recv(1)
        except OSError:
            pass

    def accept():
        while True:
            threading.Thread(target=answer, args=(listener.accept()[0],), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()

    def once(_):
        t = time.perf_counter()
        with socket.create_connection(listener.getsockname(), 60) as raw:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, nodelay)
            with client.wrap_socket(raw, server_hostname="localhost"):
                return (time.perf_counter() - t) * 1000
    with ThreadPoolExecutor(AT_ONCE) as pool:
        times = sorted(pool.map(once, range(samples)))
    print(json.dumps({"times": times, "sizes": sizes(client, server)}))


def network(rtt, loss, burst):
    sh("ip", "route", "replace", "local", "127.0.0.1", "dev", "lo", "table", "local", "src", "127.0.0.1",
       "initcwnd", str(burst), "initrwnd", "44")
    # Loopback carries both directions, so each packet waits half the round trip
    sh("tc", "qdisc", "replace", "dev", "lo", "root", "netem", "limit", "100000", "delay", f"{rtt / 2}ms", "loss", f"{loss}%")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        return worker(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    samples = int(sys.argv[1]) if len(sys.argv) > 1 else 400
    sh("ip", "link", "set", "lo", "mtu", "1500")
    sh("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")     # real packet sizes, lost one at a time
    results, size = {}, {}
    try:
        for case, (group, key) in CASES.items():
            with tempfile.TemporaryDirectory() as d:
                make_chain(d, key)
                Path(d, "openssl.cnf").write_text("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = tls\n"
                                                  f"[tls]\nGroups = {group}\n")
                for net, rtt, loss, burst, nodelay in NETWORKS:
                    network(rtt, loss, burst)
                    r = subprocess.run([sys.executable, "-m", "benchmarks.network", "--worker", d, str(samples), str(nodelay)],
                                       env={**os.environ, "OPENSSL_CONF": str(Path(d, "openssl.cnf"))},
                                       capture_output=True, text=True, timeout=600)
                    if r.returncode:
                        raise SystemExit(r.stderr)
                    out = json.loads(r.stdout)
                    results[case, net], size[case] = out["times"], out["sizes"]
    finally:
        subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
    print(f"Python {platform.python_version()}, {ssl.OPENSSL_VERSION}, Linux {platform.release()}. "
          f"{samples} handshakes per cell, {AT_ONCE} at a time.\n")
    print("| Handshake | Client sends (B) | Server sends (B) | " + " | ".join(n for n, *_ in NETWORKS) + " |")
    print("|---|---|---|" + "---|" * len(NETWORKS))
    for case in CASES:
        cells = []
        for net, *_ in NETWORKS:
            t = results[case, net]
            cells.append(f"{statistics.median(t):.0f} / {t[int(len(t) * 0.95)]:.0f}")
        print(f"| {case} | {size[case][0]:,} | {size[case][1]:,} | " + " | ".join(cells) + " |")
    print("\nTimes are median / 95th percentile in milliseconds.")


if __name__ == "__main__":
    main()
