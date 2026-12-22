"""
Rebuild nist_acvp.json.gz from NIST's ACVP-Server repository.

    python tests/vectors/build.py             # downloads about 7.5 MB
    python tests/vectors/build.py <folder>    # uses files already downloaded

The source commit and file hashes are pinned. Only the parameter sets v3 uses
are kept, and only the fields the tests read. Values are not altered.
"""
import gzip
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

COMMIT = "3adf0837732eab0f801b387692b2db2166687208"
URL = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{COMMIT}/gen-val/json-files/{{}}/internalProjection.json"
SHA256 = {
    "ML-KEM-keyGen-FIPS203": "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
    "ML-KEM-encapDecap-FIPS203": "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
    "ML-DSA-keyGen-FIPS204": "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    "ML-DSA-sigVer-FIPS204": "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
}
SETS = {"ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87"}


def kind(source, g):
    """Name of the test this group belongs to, and the fields it needs."""
    if source == "ML-KEM-keyGen-FIPS203":
        return "kem-keygen", ("d", "z", "ek")
    if source == "ML-DSA-keyGen-FIPS204":
        return "dsa-keygen", ("seed", "pk")
    if source == "ML-KEM-encapDecap-FIPS203":
        return {"encapsulationKeyCheck": ("kem-public-key-check", ("ek", "testPassed")),
                "decapsulation": ("kem-decapsulate", ("dk", "c", "k", "reason"))}.get(g["function"], (None, ()))
    if g["preHash"] == "pure":
        return "dsa-verify", ("pk", "message", "context", "signature", "testPassed")
    if g["externalMu"]:
        return "dsa-verify-mu", ("pk", "mu", "signature", "testPassed")
    return None, ()


def main():
    out = {"source": "https://github.com/usnistgov/ACVP-Server", "commit": COMMIT, "groups": []}
    for source, digest in SHA256.items():
        if len(sys.argv) > 1:
            data = Path(sys.argv[1], f"{source}.json").read_bytes()
        else:
            data = urllib.request.urlopen(URL.format(source), timeout=60).read()
        if hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit(f"{source}: hash does not match")
        for g in json.loads(data)["testGroups"]:
            name, fields = kind(source, g)
            if name and g["parameterSet"] in SETS:
                out["groups"].append({"test": name, "parameterSet": g["parameterSet"],
                                      "cases": [{k: t[k] for k in ("tcId", *fields)} for t in g["tests"]]})
    raw = json.dumps(out, separators=(",", ":")).encode()
    target = Path(__file__).with_name("nist_acvp.json.gz")
    target.write_bytes(gzip.compress(raw, 9, mtime=0))
    print(f"{target.name}: {sum(len(g['cases']) for g in out['groups'])} cases, {target.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
