"""
NIST's own ACVP test vectors for ML-KEM (FIPS 203) and ML-DSA (FIPS 204).

Everything except decapsulation runs through `cryptography`, the library v3
uses. NIST's decapsulation vectors come with expanded private keys, which that
library does not load, so they run through the OpenSSL command line instead.
Encapsulation and signing are randomised in the library, so their fixed-answer
vectors cannot be replayed; test_pqc.py covers them by round trip and interop.

This is not a FIPS validation, which only an accredited lab can perform.
"""
import gzip
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from tests.test_pqc import _run, needs_openssl, raw

DATA = json.loads(gzip.decompress(Path(__file__).with_name("vectors").joinpath("nist_acvp.json.gz").read_bytes()))
PRIVATE = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey,
           "ML-DSA-65": mldsa.MLDSA65PrivateKey, "ML-DSA-87": mldsa.MLDSA87PrivateKey}
PUBLIC = {"ML-KEM-768": mlkem.MLKEM768PublicKey, "ML-KEM-1024": mlkem.MLKEM1024PublicKey,
          "ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}
unhex = bytes.fromhex


def groups(test, count):
    """Parametrise over parameter sets, checking no vectors went missing."""
    found = [g for g in DATA["groups"] if g["test"] == test]
    assert [len(g["cases"]) for g in found] == [count, count], test
    return pytest.mark.parametrize("name,cases", [(g["parameterSet"], g["cases"]) for g in found],
                                   ids=[g["parameterSet"] for g in found])


@groups("kem-keygen", 25)
def test_ml_kem_key_generation(name, cases):
    for t in cases:
        dk = PRIVATE[name].from_seed_bytes(unhex(t["d"]) + unhex(t["z"]))
        assert raw(dk.public_key()) == unhex(t["ek"]), t["tcId"]


@groups("kem-public-key-check", 10)
def test_ml_kem_public_key_check(name, cases):
    for t in cases:
        try:
            PUBLIC[name].from_public_bytes(unhex(t["ek"])).encapsulate()
            accepted = True
        except ValueError:
            accepted = False
        assert accepted == t["testPassed"], t["tcId"]


@groups("dsa-keygen", 25)
def test_ml_dsa_key_generation(name, cases):
    for t in cases:
        assert raw(PRIVATE[name].from_seed_bytes(unhex(t["seed"])).public_key()) == unhex(t["pk"]), t["tcId"]


def _verifies(check, *args):
    try:
        check(*args)
        return True
    except InvalidSignature:
        return False


@groups("dsa-verify", 15)
def test_ml_dsa_verification(name, cases):
    for t in cases:
        pk = PUBLIC[name].from_public_bytes(unhex(t["pk"]))
        ok = _verifies(pk.verify, unhex(t["signature"]), unhex(t["message"]), unhex(t["context"]))
        assert ok == t["testPassed"], t["tcId"]


@groups("dsa-verify-mu", 15)
def test_ml_dsa_verification_of_precomputed_digest(name, cases):
    for t in cases:
        pk = PUBLIC[name].from_public_bytes(unhex(t["pk"]))
        assert _verifies(pk.verify_mu, unhex(t["signature"]), unhex(t["mu"])) == t["testPassed"], t["tcId"]


def _der(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big") if n > 255 else bytes([0x81, n])
    return bytes([tag]) + size + body


def _pkcs8(name, dk):
    """An expanded ML-KEM private key as PKCS#8 DER (OIDs 2.16.840.1.101.3.4.4.2 and .3)."""
    oid = unhex("608648016503040402" if name == "ML-KEM-768" else "608648016503040403")
    return _der(0x30, _der(0x02, b"\0"), _der(0x30, _der(0x06, oid)), _der(0x04, _der(0x04, dk)))


@needs_openssl
@groups("kem-decapsulate", 10)
def test_ml_kem_decapsulation_in_openssl(tmp_path, name, cases):
    """Half the ciphertexts are modified: the answer is then the implicit-rejection secret."""
    assert {t["reason"] for t in cases} == {"valid decapsulation", "modified ciphertext"}
    for t in cases:
        (tmp_path / "dk.der").write_bytes(_pkcs8(name, unhex(t["dk"])))
        (tmp_path / "c").write_bytes(unhex(t["c"]))
        r = _run(tmp_path, "pkeyutl", "-decap", "-inkey", "dk.der", "-keyform", "DER", "-in", "c", "-secret", "k")
        assert r.returncode == 0, r.stderr
        assert (tmp_path / "k").read_bytes() == unhex(t["k"]), t["tcId"]
