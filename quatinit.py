"""
Quatinit on the command line: a post-quantum chat between two machines.

    python -m quatinit keygen alice                     # alice.key (keep secret), alice.pub (give away)
    python -m quatinit keygen bob
    python -m quatinit listen  --key bob.key   --peer alice.pub
    python -m quatinit connect --key alice.key --peer bob.pub 127.0.0.1

Compare fingerprints over another channel (a phone call) before trusting a
.pub file. Research prototype: see Limitations in README.md.
"""

from __future__ import annotations

import argparse
import getpass
import socket
import sys
import threading

from src.qsc.bb84 import ProtocolAbort
from src.qsc.net import Closed, create_identity, fingerprint, handshake, load_private, load_public, suite_of
from src.qsc.v3 import HYBRID_768, SUITES

PORT = 7768


def _load_key(path):
    try:
        return load_private(path)
    except TypeError:                   # the file is encrypted
        return load_private(path, getpass.getpass(f"Passphrase for {path}: ").encode())


def _printable(text: str) -> str:
    """The peer's text must not be able to control this terminal."""
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in text)


def _chat(channel, messages) -> int:
    """Send each message (or each line typed) while printing what arrives."""
    failed = []

    def listen():
        try:
            while (text := channel.receive()) is not None:
                print(f"peer: {_printable(text)}", flush=True)
            print("peer has finished", flush=True)
        except ProtocolAbort as e:
            failed.append(e.reason)
            print(f"session ended: {e.reason}", file=sys.stderr, flush=True)

    t = threading.Thread(target=listen, daemon=True)
    t.start()
    try:
        for line in messages if messages else (s.rstrip("\r\n") for s in sys.stdin):
            channel.send(line)
    except (Closed, KeyboardInterrupt):
        pass
    except ValueError as e:
        print(e, file=sys.stderr)
    channel.finish()
    t.join()
    channel.close()
    return 1 if failed else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="quatinit", description="Post-quantum chat between two machines.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="create an identity")
    k.add_argument("name")
    k.add_argument("--suite", choices=list(SUITES), default=HYBRID_768.name)
    k.add_argument("--passphrase", action="store_true", help="encrypt the private key")
    f = sub.add_parser("fingerprint", help="show a public key's fingerprint")
    f.add_argument("pub")
    for name in ("listen", "connect"):
        p = sub.add_parser(name)
        p.add_argument("--key", required=True, help="your .key file")
        p.add_argument("--peer", required=True, help="the other side's .pub file")
        p.add_argument("--port", type=int, default=PORT)
        p.add_argument("--msg", action="append", help="send this and finish, instead of reading the keyboard")
        if name == "connect":
            p.add_argument("host")
        else:
            p.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this machine only)")
    a = ap.parse_args(argv)

    if a.cmd == "keygen":
        secret = None
        if a.passphrase:
            secret = getpass.getpass("New passphrase: ").encode()
            if not secret or secret != getpass.getpass("Again: ").encode():
                ap.error("passphrases are empty or differ")
        key = create_identity(a.name, SUITES[a.suite], secret)
        print(f"{a.name}.key  private{'' if secret else ', NOT encrypted'}: keep it secret\n{a.name}.pub  public\n"
              f"fingerprint: {fingerprint(key.public_key())}")
        return 0
    if a.cmd == "fingerprint":
        print(fingerprint(load_public(a.pub)))
        return 0

    key, peer = _load_key(a.key), load_public(a.peer)
    if suite_of(key) is not suite_of(peer):
        ap.error("your key and the peer's use different suites")
    if a.cmd == "connect":
        channel = handshake(socket.create_connection((a.host, a.port), 10), "A", key, peer)
    else:
        with socket.create_server((a.host, a.port)) as server:
            print(f"listening on {a.host}:{server.getsockname()[1]}", flush=True)
            while True:                 # a stranger or a failed attempt must not stop the listener
                sock, addr = server.accept()
                try:
                    channel = handshake(sock, "B", key, peer)
                    break
                except ProtocolAbort as e:
                    print(f"refused {addr[0]}: {e.reason}", file=sys.stderr, flush=True)
    print(f"connected to {fingerprint(peer)}  ({channel.handshake_bytes:,} byte handshake)", flush=True)
    return _chat(channel, a.msg)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ProtocolAbort, OSError, ValueError) as e:
        sys.exit(f"quatinit: {e}")
