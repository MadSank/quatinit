"""
v3 between two real programs over TCP, post-quantum only (no simulated QKD).

The protocol logic is Party in v3.py, unchanged. This module adds a compact
binary encoding, framing with size limits, a deadline for the handshake, an
authenticated end-of-conversation, and identity key files.

Every frame is: length (4 bytes, big-endian), type (1 byte), body. Handshake
bodies are fixed-size fields in a fixed order, so each message has exactly one
encoding and both sides hash the same transcript.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa

from src.qsc.bb84 import ProtocolAbort, canon
from src.qsc.v3 import HYBRID_768, PURE_1024, VERSION, Party, Suite

HELLO, REPLY, FINISH, RECORD = 1, 2, 3, 4
SUITE_IDS = {1: HYBRID_768, 2: PURE_1024}
KEM_SIZES = {HYBRID_768.name: (1184, 1088), PURE_1024.name: (1568, 1568)}      # public key, ciphertext
SIG_SIZES = {HYBRID_768.name: 3309, PURE_1024.name: 4627}
WIRE_VERSION = 3
MAX_TEXT = 60_000                       # bytes in one message
MAX_FRAME = MAX_TEXT + 256
HANDSHAKE_SECONDS = 10.0
MAX_PENDING = 32                        # unfinished handshakes a listener will carry


# ---- encoding ----------------------------------------------------------------

def _layout(kind: int, suite: Suite) -> list[tuple[str, int]]:
    ek, ct = KEM_SIZES[suite.name]
    sig, x = SIG_SIZES[suite.name], [("x25519", 32)] if suite.x25519 else []
    return {HELLO: [("nonce", 16), ("id", 16), ("peer", 16), ("ek", ek), *x],
            REPLY: [("nonce", 16), ("id", 16), ("ct", ct), *x, ("sig", sig), ("fin", 32)],
            FINISH: [("sig", sig), ("fin", 32)]}[kind]


def encode(kind: int, suite: Suite, msg: dict) -> bytes:
    body = b"".join(bytes.fromhex(msg[name]) for name, _ in _layout(kind, suite))
    if kind == HELLO:
        sid = next(i for i, s in SUITE_IDS.items() if s is suite)
        body = bytes([WIRE_VERSION, sid]) + body
    return body


def decode(kind: int, suite: Suite, body: bytes) -> dict:
    msg = {}
    if kind == HELLO:
        if len(body) < 2 or body[0] != WIRE_VERSION:
            raise ProtocolAbort("unsupported version", "hello")
        if SUITE_IDS.get(body[1]) is not suite:
            raise ProtocolAbort("suite is not the pinned one", "hello")
        msg, body = {"v": VERSION, "suite": suite.name}, body[2:]
    layout = _layout(kind, suite)
    if len(body) != sum(n for _, n in layout):
        raise ProtocolAbort("wrong message size", "handshake")
    at = 0
    for name, n in layout:
        msg[name] = body[at:at + n].hex()
        at += n
    return msg


# ---- framing -----------------------------------------------------------------

class Closed(Exception):
    """The TCP connection ended."""


class _Frames:
    def __init__(self, sock: socket.socket):
        self.sock, self.deadline = sock, None
        self.sent = self.received = 0

    def _arm(self) -> None:
        if self.deadline is None:
            self.sock.settimeout(None)
            return
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise ProtocolAbort("handshake took too long", "handshake")
        self.sock.settimeout(left)

    def _read(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            try:
                self._arm()
                part = self.sock.recv(n - len(out))
            except TimeoutError:
                raise ProtocolAbort("handshake took too long", "handshake") from None
            except OSError:
                raise Closed from None
            if not part:
                raise Closed
            out += part
        self.received += n
        return bytes(out)

    def send(self, kind: int, body: bytes) -> None:
        frame = len(body).to_bytes(4, "big") + bytes([kind]) + body
        try:
            self._arm()
            self.sock.sendall(frame)
        except TimeoutError:
            raise ProtocolAbort("handshake took too long", "handshake") from None
        except OSError:
            raise Closed from None
        self.sent += len(frame)

    def receive(self, kind: int, limit: int) -> bytes:
        head = self._read(5)
        n = int.from_bytes(head[:4], "big")
        if head[4] != kind:
            raise ProtocolAbort("unexpected message", "framing")
        if n > limit:                   # checked before any memory is set aside
            raise ProtocolAbort("message too large", "framing")
        return self._read(n)


# ---- the channel -------------------------------------------------------------

class Channel:
    """An established v3 session on a socket. One thread may send while another
    receives. Any bad record closes the connection for good: TCP delivers in
    order, so a record that fails means tampering, not loss."""

    def __init__(self, frames: _Frames, party: Party):
        self._frames, self._party = frames, party
        self._lock = threading.Lock()
        self._said_bye = self._peer_done = False
        self.handshake_bytes = frames.sent + frames.received

    def _record(self, text: str, last: bool = False) -> None:
        with self._lock:
            if self._said_bye:
                raise Closed
            self._said_bye = last       # set under the lock, so nothing follows the goodbye
            rec = self._party.seal(text)
            self._frames.send(RECORD, rec["hdr"]["seq"].to_bytes(8, "big") + bytes.fromhex(rec["ct"]))

    def send(self, text: str) -> None:
        if len(text.encode("utf-8")) > MAX_TEXT:
            raise ValueError("message too long")
        self._record("m" + text)

    def receive(self) -> str | None:
        """The next message, or None once the peer has finished. A connection cut
        without an authenticated goodbye raises, so truncation is never silent."""
        if self._peer_done:
            return None
        try:
            text = self._next()
        except ProtocolAbort:
            self.close()                # stops our own sending too
            raise
        self._peer_done = text is None
        return text

    def _next(self) -> str | None:
        try:
            body = self._frames.receive(RECORD, MAX_FRAME)
        except Closed:
            raise ProtocolAbort("connection cut before the peer finished", "records") from None
        hdr = {"v": VERSION, "sid": self._party.sid, "dir": self._party.recv_dir, "seq": int.from_bytes(body[:8], "big")}
        if len(body) < 8 or hdr["seq"] != self._party.rx.next:
            raise ProtocolAbort("record out of order", "records")
        try:
            text = self._party.open({"hdr": hdr, "ct": body[8:].hex()})
        except ValueError as e:
            raise ProtocolAbort(f"bad record: {e}", "records") from None
        if text == "bye":
            return None
        if not text.startswith("m"):
            raise ProtocolAbort("unknown record", "records")
        return text[1:]

    def finish(self) -> None:
        """Tell the peer, under encryption, that nothing more is coming."""
        try:
            self._record("bye", last=True)
        except Closed:
            pass

    def close(self) -> None:
        self._frames.sock.close()


def handshake(sock: socket.socket, role: str, identity, peer, seconds: float = HANDSHAKE_SECONDS) -> Channel:
    """Run v3 on a connected socket as "A" (client) or "B" (server)."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)      # do not hold back short messages
    except OSError:
        pass                            # not a TCP socket (tests use socketpair)
    frames = _Frames(sock)
    frames.deadline = time.monotonic() + seconds
    try:
        suite = suite_of(identity)
        party = Party(role, identity, peer, suite)

        def put(kind, msg):
            frames.send(kind, encode(kind, suite, msg))

        def get(kind):
            return decode(kind, suite, frames.receive(kind, 2 + sum(n for _, n in _layout(kind, suite))))

        if role == "A":
            put(HELLO, party.hello())
            put(FINISH, party.on_reply(get(REPLY)))
        else:
            put(REPLY, party.on_hello(get(HELLO)))
            party.on_finish(get(FINISH))
        party.mix_qkd(None)
    except ProtocolAbort:
        sock.close()
        raise
    except Closed:
        sock.close()
        raise ProtocolAbort("peer closed the connection", "handshake") from None
    except Exception as e:              # malformed keys or shares
        sock.close()
        raise ProtocolAbort(f"malformed handshake: {type(e).__name__}", "handshake") from None
    frames.deadline = None
    sock.settimeout(None)
    return Channel(frames, party)


def accept(server: socket.socket, identity, peer, refused=lambda address, reason: None,
           seconds: float = HANDSHAKE_SECONDS, limit: int = MAX_PENDING) -> Channel:
    """Wait for the pinned peer. Handshakes run side by side, so a stranger who
    connects and says nothing does not keep the peer waiting. Beyond `limit`
    unfinished ones, new connections are closed at once."""
    lock, pending, won = threading.Lock(), set(), []

    def attempt(sock, address):
        try:
            channel = handshake(sock, "B", identity, peer, seconds)
        except ProtocolAbort as e:
            with lock:
                pending.discard(sock)
                over = bool(won)
            if not over:
                refused(address, e.reason)
            return
        with lock:
            pending.discard(sock)
            if won:                     # the peer connected twice; keep the first
                channel.close()
            else:
                won.append(channel)

    server.settimeout(0.05)
    while True:
        with lock:
            if won:
                for sock in pending:    # wakes its thread, which then closes it
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                return won[0]
        try:
            sock, address = server.accept()
        except TimeoutError:
            continue
        with lock:
            full = len(pending) >= limit
            if not full:
                pending.add(sock)
        if full:
            sock.close()
            refused(address[0], "too many unfinished connections")
        else:
            threading.Thread(target=attempt, args=(sock, address[0]), daemon=True).start()


# ---- identity keys -----------------------------------------------------------

def suite_of(key) -> Suite:
    for suite in SUITE_IDS.values():
        if isinstance(key, (suite.sig_private, suite.sig_public)):
            return suite
    raise ValueError("not an ML-DSA-65 or ML-DSA-87 key")


def fingerprint(public_key) -> str:
    """For reading aloud: 128 bits of SHA3-256 in groups of four."""
    raw = public_key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    h = hashlib.sha3_256(raw).hexdigest()[:32]
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))


def create_identity(path: Path, suite: Suite = HYBRID_768, passphrase: bytes | None = None):
    """Write <path>.key (private) and <path>.pub. Never overwrites a file."""
    key = suite.sig_private.generate()
    enc = ser.BestAvailableEncryption(passphrase) if passphrase else ser.NoEncryption()
    files = [(Path(f"{path}.key"), key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, enc), 0o600),
             (Path(f"{path}.pub"), key.public_key().public_bytes(ser.Encoding.PEM,
                                                                 ser.PublicFormat.SubjectPublicKeyInfo), 0o644)]
    for file, _, _ in files:
        if file.exists():
            raise FileExistsError(f"{file} already exists")
    for file, data, mode in files:
        with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as f:
            f.write(data)
    return key


def _rotation_text(old_public, new_public) -> bytes:
    raw = [k.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo).hex() for k in (old_public, new_public)]
    return canon(["quatinit key rotation v1", *raw])        # no handshake signature starts like this


def make_rotation(old_key, new_key) -> str:
    """A statement that new_key replaces old_key. The old key vouches for the new
    one, and the new key signs too, so nobody can claim a key they do not hold."""
    text = _rotation_text(old_key.public_key(), new_key.public_key())
    pem = new_key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
    return json.dumps({"new": pem, "signed_by_old": old_key.sign(text).hex(), "signed_by_new": new_key.sign(text).hex()})


def apply_rotation(pub_file: Path, statement: str):
    """Replace a pinned public key if the key pinned now signed the statement.
    An old statement cannot be replayed: it names a key that is no longer pinned."""
    old = load_public(pub_file)
    try:
        msg = json.loads(statement)
        new = ser.load_pem_public_key(msg["new"].encode())
        suite_of(new)
        text = _rotation_text(old, new)
        old.verify(bytes.fromhex(msg["signed_by_old"]), text)
        new.verify(bytes.fromhex(msg["signed_by_new"]), text)
    except Exception:
        raise ValueError(f"not a valid replacement for the key in {pub_file}") from None
    tmp = Path(f"{pub_file}.new")
    tmp.write_text(msg["new"], encoding="ascii")
    os.replace(tmp, pub_file)           # the pinned file is always whole
    return new


def load_private(path: Path, passphrase: bytes | None = None):
    key = ser.load_pem_private_key(Path(path).read_bytes(), passphrase)
    if not isinstance(key, (mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey)):
        raise ValueError(f"{path} is not an ML-DSA-65 or ML-DSA-87 private key")
    return key


def load_public(path: Path):
    key = ser.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, (mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey)):
        raise ValueError(f"{path} is not an ML-DSA-65 or ML-DSA-87 public key")
    return key
