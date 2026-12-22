"""
Post-quantum checks: FIPS 203/204 sizes and failure behaviour, algorithm
suites, and interoperability with the OpenSSL command line.

These do not replace NIST's ACVP validation vectors; they check the
properties the protocol in src/qsc/v3.py relies on.
"""
import re
import shutil
import subprocess

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from src.qsc.bb84 import ProtocolAbort
from src.qsc.channel import run_session
from src.qsc.v3 import HYBRID_768, PURE_1024, SUITES, Party, Policy
from src.qsc.wire import Adversary


def raw(pk):
    return pk.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


# ---- FIPS 203 (ML-KEM) -----------------------------------------------------

KEMS = [(mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1184, 1088),
        (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568, 1568)]


@pytest.mark.parametrize("Priv,Pub,ek_len,ct_len", KEMS)
def test_ml_kem_sizes_and_round_trip(Priv, Pub, ek_len, ct_len):
    dk = Priv.generate()
    ek = raw(dk.public_key())
    ss, ct = Pub.from_public_bytes(ek).encapsulate()
    assert (len(ek), len(ct), len(ss)) == (ek_len, ct_len, 32)
    assert dk.decapsulate(ct) == ss


@pytest.mark.parametrize("Priv,Pub,ek_len,ct_len", KEMS)
def test_ml_kem_implicit_rejection(Priv, Pub, ek_len, ct_len):
    """A changed ciphertext gives a different, repeatable secret and no error,
    so a decryption oracle learns nothing from the KEM itself."""
    dk = Priv.generate()
    ss, ct = dk.public_key().encapsulate()
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    assert dk.decapsulate(bad) != ss
    assert dk.decapsulate(bad) == dk.decapsulate(bad)


@pytest.mark.parametrize("Priv,Pub,ek_len,ct_len", KEMS)
def test_ml_kem_rejects_malformed_public_keys(Priv, Pub, ek_len, ct_len):
    ek = raw(Priv.generate().public_key())
    with pytest.raises(ValueError):
        Pub.from_public_bytes(ek[:-1])
    # FIPS 203 modulus check: coefficients must be below q = 3329
    with pytest.raises(ValueError):
        Pub.from_public_bytes(b"\xff\xff\xff" + ek[3:]).encapsulate()


# ---- FIPS 204 (ML-DSA) -----------------------------------------------------

@pytest.mark.parametrize("Priv,pk_len,sig_len", [(mldsa.MLDSA65PrivateKey, 1952, 3309),
                                                 (mldsa.MLDSA87PrivateKey, 2592, 4627)])
def test_ml_dsa_sizes_and_verification(Priv, pk_len, sig_len):
    sk = Priv.generate()
    pk, sig = sk.public_key(), sk.sign(b"transcript")
    assert (len(raw(pk)), len(sig)) == (pk_len, sig_len)
    pk.verify(sig, b"transcript")
    with pytest.raises(InvalidSignature):
        pk.verify(sig, b"transcripT")
    with pytest.raises(InvalidSignature):
        pk.verify(sig[:-1] + bytes([sig[-1] ^ 1]), b"transcript")


# ---- suites ------------------------------------------------------------------

@pytest.mark.parametrize("suite", SUITES.values(), ids=SUITES)
def test_every_suite_delivers_both_ways(suite):
    rep = run_session("v3", ["hello"], replies=["hi"], v3_policy=Policy(suite=suite, qkd="off"))
    assert rep.accepted == ["hello"] and rep.replies_accepted == ["hi"]
    assert ("x25519" in rep.key_sources) == suite.x25519


class _ChangeSuite(Adversary):
    def on_classical(self, env):
        if env.kind == "hello":
            env.payload["suite"] = PURE_1024.name
        return env


def test_suite_cannot_be_changed_in_transit():
    rep = run_session("v3", ["x"], _ChangeSuite(), v3_policy=Policy(qkd="off"))
    assert rep.aborted and "suite" in rep.abort_reason and not rep.accepted


def test_peers_with_different_suites_refuse_to_talk():
    a65, b65 = mldsa.MLDSA65PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
    a87, b87 = mldsa.MLDSA87PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
    alice = Party("A", a65, b65.public_key(), HYBRID_768)
    bob = Party("B", b87, a87.public_key(), PURE_1024)
    with pytest.raises(ProtocolAbort, match="suite"):
        bob.on_hello(alice.hello())


def test_identity_key_must_match_suite():
    a, b = mldsa.MLDSA65PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
    with pytest.raises(ValueError):
        Party("A", a, b.public_key(), PURE_1024)


def _established(suite):
    a, b = suite.sig_private.generate(), suite.sig_private.generate()
    alice, bob = Party("A", a, b.public_key(), suite), Party("B", b, a.public_key(), suite)
    bob.on_finish(alice.on_reply(bob.on_hello(alice.hello())))
    alice.mix_qkd(None)
    bob.mix_qkd(None)
    return alice, bob


@pytest.mark.parametrize("suite", SUITES.values(), ids=SUITES)
def test_no_handshake_secret_outlives_the_handshake(suite):
    """The handshake secret used to stay in memory, and from it the first traffic
    key (so every earlier message) could be rebuilt."""
    for party in _established(suite):
        for name in ("hs", "master", "fin_a", "fin_b", "dk", "x"):
            assert getattr(party, name) is None, name


def test_used_message_keys_are_gone():
    alice, bob = _established(HYBRID_768)
    first = alice.tx.chain
    for i in range(3):
        assert bob.open(alice.seal(f"m{i}")) == f"m{i}"
    for party in (alice, bob):
        held = [v for d in (party.tx, party.rx) for v in (d.chain, *d.skipped.values())]
        assert first not in held


# ---- interoperability with the OpenSSL command line -----------------------------

def _openssl():
    exe = shutil.which("openssl")
    if not exe:
        return None
    m = re.match(r"OpenSSL (\d+)\.(\d+)", subprocess.run([exe, "version"], capture_output=True, text=True).stdout)
    return exe if m and (int(m[1]), int(m[2])) >= (3, 5) else None


OPENSSL = _openssl()
needs_openssl = pytest.mark.skipif(not OPENSSL, reason="needs OpenSSL 3.5 or newer")


def _run(cwd, *args):
    return subprocess.run([OPENSSL, *args], cwd=cwd, capture_output=True, text=True)


def _pem(tmp_path, sk):
    (tmp_path / "sk.pem").write_bytes(sk.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    (tmp_path / "pk.pem").write_bytes(sk.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))


@needs_openssl
@pytest.mark.parametrize("Priv", [mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey])
def test_ml_dsa_interoperates_with_openssl(tmp_path, Priv):
    sk = Priv.generate()
    _pem(tmp_path, sk)
    (tmp_path / "msg").write_bytes(b"signed here, verified there")
    (tmp_path / "ours.sig").write_bytes(sk.sign(b"signed here, verified there"))
    r = _run(tmp_path, "pkeyutl", "-verify", "-pubin", "-inkey", "pk.pem", "-rawin", "-in", "msg", "-sigfile", "ours.sig")
    assert r.returncode == 0, r.stderr
    r = _run(tmp_path, "pkeyutl", "-sign", "-inkey", "sk.pem", "-rawin", "-in", "msg", "-out", "theirs.sig")
    assert r.returncode == 0, r.stderr
    sk.public_key().verify((tmp_path / "theirs.sig").read_bytes(), b"signed here, verified there")


@needs_openssl
@pytest.mark.parametrize("Priv", [mlkem.MLKEM768PrivateKey, mlkem.MLKEM1024PrivateKey])
def test_ml_kem_interoperates_with_openssl(tmp_path, Priv):
    dk = Priv.generate()
    _pem(tmp_path, dk)
    r = _run(tmp_path, "pkeyutl", "-encap", "-pubin", "-inkey", "pk.pem", "-out", "ct", "-secret", "ss")
    assert r.returncode == 0, r.stderr
    assert dk.decapsulate((tmp_path / "ct").read_bytes()) == (tmp_path / "ss").read_bytes()
    ss, ct = dk.public_key().encapsulate()
    (tmp_path / "ct2").write_bytes(ct)
    r = _run(tmp_path, "pkeyutl", "-decap", "-inkey", "sk.pem", "-in", "ct2", "-secret", "ss2")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "ss2").read_bytes() == ss
