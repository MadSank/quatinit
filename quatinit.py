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
import os
import socket
import sys
import threading

from src.qsc.bb84 import ProtocolAbort
from src.qsc.net import (Closed, apply_rotation, create_identity, fingerprint, handshake, load_private, load_public,
                         make_rotation, suite_of)
from src.qsc.v3 import HYBRID_768, SUITES

PORT = 7768


def _load_key(path):
    try:
        return load_private(path)
    except TypeError:                   # the file is encrypted
        return load_private(path, getpass.getpass(f"Passphrase for {path}: ").encode())


def _new_passphrase(ap):
    secret = getpass.getpass("New passphrase: ").encode()
    if not secret or secret != getpass.getpass("Again: ").encode():
        ap.error("passphrases are empty or differ")
    return secret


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
    r = sub.add_parser("rotate", help="replace your identity with a new one, vouched for by the old")
    r.add_argument("old", help="your current .key file")
    r.add_argument("name", help="name for the new identity")
    r.add_argument("--passphrase", action="store_true", help="encrypt the new private key")
    u = sub.add_parser("update", help="accept a peer's new key")
    u.add_argument("pub", help="the .pub file you have pinned; it is replaced")
    u.add_argument("rotation", help="the .rotation file the peer sent")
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
        secret = _new_passphrase(ap) if a.passphrase else None
        key = create_identity(a.name, SUITES[a.suite], secret)
        print(f"{a.name}.key  private{'' if secret else ', NOT encrypted'}: keep it secret\n{a.name}.pub  public\n"
              f"fingerprint: {fingerprint(key.public_key())}")
        return 0
    if a.cmd == "rotate":
        old = _load_key(a.old)
        if os.path.exists(f"{a.name}.rotation"):
            ap.error(f"{a.name}.rotation already exists")
        new = create_identity(a.name, suite_of(old), _new_passphrase(ap) if a.passphrase else None)
        with open(f"{a.name}.rotation", "x", encoding="ascii") as out:
            out.write(make_rotation(old, new))
        print(f"send {a.name}.rotation to your peers; once they have updated, delete {a.old}\nfingerprint: {fingerprint(new.public_key())}")
        return 0
    if a.cmd == "update":
        if os.path.getsize(a.rotation) > 100_000:
            ap.error("that is not a rotation file")
        with open(a.rotation, encoding="ascii") as src:
            new = apply_rotation(a.pub, src.read())
        print(f"{a.pub} updated\nfingerprint: {fingerprint(new)}")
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
