"""v3 over real TCP sockets, and between two real processes."""
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import quatinit
from src.qsc import net
from src.qsc.bb84 import ProtocolAbort
from src.qsc.v3 import HYBRID_768, PURE_1024, SUITES, Party
from src.qsc.wire import ShorOracle

ROOT = Path(__file__).resolve().parent.parent


def _pair(suite=HYBRID_768):
    return suite.sig_private.generate(), suite.sig_private.generate()


def _run_both(a, b, seconds=5.0, a_peer=None, b_peer=None):
    """Handshake over a real connection. Returns (alice, bob), each a Channel or the abort."""
    with socket.create_server(("127.0.0.1", 0)) as srv:
        out = {}

        def bob():
            sock, _ = srv.accept()
            try:
                out["b"] = net.handshake(sock, "B", b, b_peer or a.public_key(), seconds)
            except ProtocolAbort as e:
                out["b"] = e
        t = threading.Thread(target=bob)
        t.start()
        try:
            out["a"] = net.handshake(socket.create_connection(srv.getsockname()), "A", a, a_peer or b.public_key(), seconds)
        except ProtocolAbort as e:
            out["a"] = e
        t.join(seconds + 5)
    return out["a"], out["b"]


@pytest.fixture
def channels():
    a, b = _run_both(*_pair())
    yield a, b
    a.close()
    b.close()


@pytest.mark.parametrize("suite", SUITES.values(), ids=SUITES)
def test_messages_both_ways_over_tcp(suite):
    a, b = _run_both(*_pair(suite))
    a.send("hello")
    a.send("")
    a.send("bye")                       # a message that looks like the goodbye
    b.send("héllo ☂")
    a.finish()
    b.finish()
    assert [b.receive() for _ in range(4)] == ["hello", "", "bye", None]
    assert [a.receive() for _ in range(2)] == ["héllo ☂", None]
    a.close()
    b.close()


def test_binary_handshake_is_half_the_size_of_json(channels):
    a, b = channels
    assert a.handshake_bytes == b.handshake_bytes == 9115


def test_encoding_round_trips():
    for suite in SUITES.values():
        a, b = _pair(suite)
        alice, bob = Party("A", a, b.public_key(), suite), Party("B", b, a.public_key(), suite)
        hello = alice.hello()
        reply = bob.on_hello(hello)
        finish = alice.on_reply(reply)
        for kind, msg in ((net.HELLO, hello), (net.REPLY, reply), (net.FINISH, finish)):
            body = net.encode(kind, suite, msg)
            assert net.decode(kind, suite, body) == msg
            for wrong in (body[:-1], body + b"\0", b""):
                with pytest.raises(ProtocolAbort):
                    net.decode(kind, suite, wrong)


def test_stranger_is_refused():
    a, b = _pair()
    stranger = HYBRID_768.sig_private.generate()
    ra, rb = _run_both(a, b, b_peer=stranger.public_key())
    assert isinstance(ra, ProtocolAbort) and isinstance(rb, ProtocolAbort)
    assert "wrong parties" in rb.reason


def test_other_suite_is_refused():
    a, _ = _pair(HYBRID_768)
    b, peer = _pair(PURE_1024)
    ra, rb = _run_both(a, b, a_peer=HYBRID_768.sig_private.generate().public_key(), b_peer=peer.public_key())
    assert isinstance(ra, ProtocolAbort) and isinstance(rb, ProtocolAbort)


def _bob_against(data, seconds=5.0, hold=False):
    """Send raw bytes to a listening Bob; return (abort, seconds taken)."""
    a, b = _pair()
    ours, theirs = socket.socketpair()
    if data:
        ours.sendall(data)
    if not hold:
        ours.shutdown(socket.SHUT_WR)
    t = time.monotonic()
    with pytest.raises(ProtocolAbort) as e:
        net.handshake(theirs, "B", b, a.public_key(), seconds)
    ours.close()
    return e.value, time.monotonic() - t


@pytest.mark.parametrize("data,reason", [
    (b"", "closed"),
    (b"GET / HTTP/1.1\r\n\r\n", "unexpected"),
    (b"\xff\xff\xff\xff\x01", "too large"),             # refused on the header alone
    (b"\0\0\0\x02\x01\x09\x01", "version"),
    (b"\0\0\0\x02\x01\x03\x07", "suite"),
    (b"\0\0\0\x05\x01\x03\x01abc", "size"),
])
def test_malformed_input_is_refused(data, reason):
    abort, _ = _bob_against(data)
    assert reason in abort.reason


def test_silent_peer_times_out():
    abort, took = _bob_against(b"\0\0", seconds=0.3, hold=True)
    assert "too long" in abort.reason and took < 3


def _listen(server, key, peer, **options):
    got, refused = [], []
    t = threading.Thread(target=lambda: got.append(net.accept(server, key, peer, lambda *r: refused.append(r), **options)))
    t.start()
    return t, got, refused


def test_silent_strangers_do_not_block_the_peer():
    a, b = _pair()
    with socket.create_server(("127.0.0.1", 0)) as server:
        t, got, _ = _listen(server, b, a.public_key(), seconds=30)
        strangers = [socket.create_connection(server.getsockname()) for _ in range(5)]
        start = time.monotonic()
        alice = net.handshake(socket.create_connection(server.getsockname()), "A", a, b.public_key())
        t.join(10)
        assert time.monotonic() - start < 5         # far less than their 30 seconds
        alice.send("hi")
        assert got[0].receive() == "hi"
        for s in strangers:
            s.settimeout(5)
            try:
                assert s.recv(1) == b""             # let go once the peer is in
            except ConnectionError:
                pass
            s.close()
        alice.close()
        got[0].close()


def test_unfinished_handshakes_are_capped():
    a, b = _pair()
    with socket.create_server(("127.0.0.1", 0)) as server:
        t, got, refused = _listen(server, b, a.public_key(), seconds=1, limit=2)
        strangers = [socket.create_connection(server.getsockname()) for _ in range(5)]
        time.sleep(0.4)
        assert [r for _, r in refused] == ["too many unfinished connections"] * 3
        time.sleep(1.2)                             # the two held slots time out and free up
        alice = net.handshake(socket.create_connection(server.getsockname()), "A", a, b.public_key())
        t.join(10)
        assert got and len(refused) == 5
        for s in (*strangers, alice, got[0]):
            s.close()


def test_slow_drip_cannot_extend_the_deadline():
    a, b = _pair()
    ours, theirs = socket.socketpair()
    stop = threading.Event()

    def drip():
        for byte in (1266).to_bytes(4, "big") + b"\x01" + bytes(1000):
            if stop.wait(0.05):
                return
            try:
                ours.sendall(bytes([byte]))
            except OSError:
                return
    threading.Thread(target=drip, daemon=True).start()
    t = time.monotonic()
    with pytest.raises(ProtocolAbort, match="too long"):
        net.handshake(theirs, "B", b, a.public_key(), 0.5)
    stop.set()
    ours.close()
    assert time.monotonic() - t < 3


def test_cut_connection_is_not_a_clean_end(channels):
    a, b = channels
    a.send("one")
    a.close()                           # no goodbye
    assert b.receive() == "one"
    with pytest.raises(ProtocolAbort, match="cut"):
        b.receive()


def _record(channel, text):
    rec = channel._party.seal(text)
    return rec["hdr"]["seq"].to_bytes(8, "big") + bytes.fromhex(rec["ct"])


def test_changed_record_ends_the_session(channels):
    a, b = channels
    body = _record(a, "mhi")
    a._frames.send(net.RECORD, body[:-1] + bytes([body[-1] ^ 1]))
    a._frames.send(net.RECORD, body)    # the real one, right behind it
    with pytest.raises(ProtocolAbort, match="bad record"):
        b.receive()
    with pytest.raises(ProtocolAbort):
        b.receive()                     # no carrying on after tampering
    with pytest.raises(net.Closed):
        b.send("still here?")


def test_repeated_record_ends_the_session(channels):
    a, b = channels
    body = _record(a, "mhi")
    a._frames.send(net.RECORD, body)
    a._frames.send(net.RECORD, body)
    assert b.receive() == "hi"
    with pytest.raises(ProtocolAbort, match="out of order"):
        b.receive()


def test_nothing_follows_the_goodbye(channels):
    a, b = channels
    a.finish()
    with pytest.raises(net.Closed):
        a.send("one more")
    a.finish()                          # harmless twice
    assert b.receive() is None and b.receive() is None


def test_message_size_limit(channels):
    a, b = channels
    a.send("x" * net.MAX_TEXT)
    assert len(b.receive()) == net.MAX_TEXT
    with pytest.raises(ValueError):
        a.send("x" * (net.MAX_TEXT + 1))


def test_ephemeral_keys_are_not_recorded(channels):
    """The red-team simulator used to keep every X25519 private key, in every process."""
    assert ShorOracle.recording is False and not ShorOracle._registry


def test_identity_files(tmp_path):
    key = net.create_identity(tmp_path / "id", passphrase=b"secret")
    assert net.fingerprint(net.load_public(tmp_path / "id.pub")) == net.fingerprint(key.public_key())
    assert net.load_private(tmp_path / "id.key", b"secret").public_key() == key.public_key()
    with pytest.raises(ValueError):
        net.load_private(tmp_path / "id.key", b"wrong")
    with pytest.raises(FileExistsError):
        net.create_identity(tmp_path / "id")


def test_rotation_moves_the_pin_and_cannot_be_replayed(tmp_path):
    for suite in SUITES.values():
        one, two, three = (suite.sig_private.generate() for _ in range(3))
        pin = tmp_path / f"{suite.name}.pub"
        pin.write_bytes(one.public_key().public_bytes(net.ser.Encoding.PEM, net.ser.PublicFormat.SubjectPublicKeyInfo))
        first, second = net.make_rotation(one, two), net.make_rotation(two, three)
        with pytest.raises(ValueError):
            net.apply_rotation(pin, second)         # skips a step
        net.apply_rotation(pin, first)
        assert net.load_public(pin) == two.public_key()
        for stale in (first, net.make_rotation(one, three)):     # replayed, or signed by the retired key
            with pytest.raises(ValueError):
                net.apply_rotation(pin, stale)
        net.apply_rotation(pin, second)
        assert net.load_public(pin) == three.public_key()


def test_forged_rotation_leaves_the_pin_alone(tmp_path):
    key, stranger = _pair()
    net.create_identity(tmp_path / "x")
    pin = tmp_path / "x.pub"
    before = pin.read_bytes()
    good = json.loads(net.make_rotation(net.load_private(tmp_path / "x.key"), key))
    forged = json.loads(net.make_rotation(stranger, key))
    swapped = {**good, "new": json.loads(net.make_rotation(key, stranger))["new"]}
    unproven = {**good, "signed_by_new": forged["signed_by_old"]}
    for bad in (forged, swapped, unproven, {}, [], {**good, "new": "junk"}):
        with pytest.raises(ValueError, match="not a valid replacement"):
            net.apply_rotation(pin, json.dumps(bad))
    assert pin.read_bytes() == before


def test_rotation_from_the_command_line(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    for args in (["keygen", "alice"], ["rotate", "alice.key", "alice2"], ["update", "alice.pub", "alice2.rotation"]):
        assert quatinit.main(args) == 0
    assert (tmp_path / "alice.pub").read_text() == (tmp_path / "alice2.pub").read_text()
    with pytest.raises(ValueError):
        quatinit.main(["update", "alice.pub", "alice2.rotation"])       # already used


def test_two_processes_talk(tmp_path):
    for name in ("alice", "bob"):
        net.create_identity(tmp_path / name)
    cmd = [sys.executable, "-m", "quatinit"]
    bob = subprocess.Popen([*cmd, "listen", "--port", "0", "--key", tmp_path / "bob.key", "--peer", tmp_path / "alice.pub",
                            "--msg", "hi alice"], cwd=ROOT, stdout=subprocess.PIPE, text=True)
    try:
        port = bob.stdout.readline().strip().rsplit(":", 1)[1]
        alice = subprocess.run([*cmd, "connect", "127.0.0.1", "--port", port, "--key", tmp_path / "alice.key",
                                "--peer", tmp_path / "bob.pub", "--msg", "hi bob", "--msg", "\x1b[2J"],
                               cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30,
                               env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"})
        out = bob.communicate(timeout=30)[0]
    finally:
        bob.kill()
    assert alice.returncode == bob.returncode == 0, alice.stderr
    assert "peer: hi alice" in alice.stdout
    assert "peer: hi bob" in out and "\x1b" not in out      # no terminal control from the peer
