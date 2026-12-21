#!/usr/bin/env python3
import base64
import copy
import hashlib
import json
import pathlib
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from manifest import Reject, canonical, key_id, parse_strict, sign_manifest, verify_envelope

def H(ch, n=64):
    return ch * n

def make_manifest(epoch=12):
    records = [
        {"path":"README.md","sha256":H("a"),"bytes":8,"git_blob":H("1",40),"kind":"file","lfs_oid":None},
        {"path":"deps/lfs/data.bin","sha256":H("b"),"bytes":8192,"git_blob":H("2",40),"kind":"git-lfs","lfs_oid":H("b")},
        {"path":"src/main.rs","sha256":H("c"),"bytes":64,"git_blob":H("3",40),"kind":"file","lfs_oid":None},
    ]
    subs = [
        {"path":"deps/child","commit":H("4",40),"tree":H("5",40),"url":"https://example.invalid/child.git","manifest_sha256":H("d")},
        {"path":"deps/lfs","commit":H("6",40),"tree":H("7",40),"url":"https://example.invalid/lfs.git","manifest_sha256":H("e")},
        {"path":"deps/lfs/deps/leaf","commit":H("8",40),"tree":H("9",40),"url":"https://example.invalid/leaf.git","manifest_sha256":H("f")},
    ]
    return {
        "schema":"recursive-source-manifest-v1",
        "repository":"https://example.invalid/recursive-source.git",
        "source_ref":"refs/heads/research-fixture",
        "source_kind":"committed-git-tree",
        "root_commit":H("a",40),
        "root_tree":H("b",40),
        "included_paths":["README.md","deps","src"],
        "policy_epoch":epoch,
        "records":records,
        "files":len(records),
        "bytes":sum(r["bytes"] for r in records),
        "submodules":subs,
        "lfs_oids":[H("b")],
        "multi_file_atomic_view":True,
        "production_authorized":False,
    }

def expect_reject(fn, label):
    try:
        fn()
    except Reject:
        return 1
    raise AssertionError(label)
def one_run():
    checks = 0
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes_raw()
    kid = key_id(public)
    trust = {"trusted_keys":{kid:public.hex()},"revoked_keys":[],"minimum_epoch":12}
    manifest = make_manifest()
    envelope = sign_manifest(manifest, private)
    result = verify_envelope(envelope, trust)
    assert result["policy_epoch"] == 12
    assert result["manifest_sha256"] == hashlib.sha256(canonical(manifest)).hexdigest()
    checks += 1

    stale = copy.deepcopy(envelope)
    stale["manifest"]["root_commit"] = H("0",40)
    checks += expect_reject(lambda:verify_envelope(stale,trust),"root commit tamper")

    stale = copy.deepcopy(envelope)
    stale["manifest"]["submodules"][2]["commit"] = H("0",40)
    checks += expect_reject(lambda:verify_envelope(stale,trust),"nested submodule commit tamper")

    stale = copy.deepcopy(envelope)
    stale["manifest"]["submodules"][1]["tree"] = H("0",40)
    checks += expect_reject(lambda:verify_envelope(stale,trust),"submodule tree tamper")

    stale = copy.deepcopy(envelope)
    stale["manifest"]["records"][1]["lfs_oid"] = H("0")
    checks += expect_reject(lambda:verify_envelope(stale,trust),"LFS payload tamper")

    stale = copy.deepcopy(envelope)
    stale["manifest"]["records"].pop(1)
    checks += expect_reject(lambda:verify_envelope(stale,trust),"record removal")

    stale = copy.deepcopy(envelope)
    stale["manifest"]["included_paths"] = ["README.md","src"]
    checks += expect_reject(lambda:verify_envelope(stale,trust),"scope narrowing omission")

    stale = copy.deepcopy(envelope)
    stale["manifest"]["records"][0]["path"] = "../outside"
    checks += expect_reject(lambda:verify_envelope(stale,trust),"unsafe path")

    stale = copy.deepcopy(envelope)
    stale["manifest"]["records"].reverse()
    checks += expect_reject(lambda:verify_envelope(stale,trust),"record ordering")
    revoked = {"trusted_keys":{kid:public.hex()},"revoked_keys":[kid],"minimum_epoch":12}
    checks += expect_reject(lambda:verify_envelope(envelope,revoked),"revoked signer")

    wrong_private = Ed25519PrivateKey.generate()
    wrong_public = wrong_private.public_key().public_bytes_raw()
    wrong_id = key_id(wrong_public)
    wrong_trust = {"trusted_keys":{wrong_id:wrong_public.hex()},"revoked_keys":[],"minimum_epoch":12}
    checks += expect_reject(lambda:verify_envelope(envelope,wrong_trust),"wrong pinned key")

    rollback_envelope = sign_manifest(make_manifest(epoch=11),private)
    checks += expect_reject(lambda:verify_envelope(rollback_envelope,trust),"epoch rollback")

    bad_signature = copy.deepcopy(envelope)
    raw = bytearray(base64.b64decode(bad_signature["signature"]))
    raw[0] ^= 1
    bad_signature["signature"] = base64.b64encode(raw).decode()
    checks += expect_reject(lambda:verify_envelope(bad_signature,trust),"signature mutation")

    bad_digest = copy.deepcopy(envelope)
    bad_digest["manifest_sha256"] = H("0")
    checks += expect_reject(lambda:verify_envelope(bad_digest,trust),"manifest digest mutation")

    bad_schema = copy.deepcopy(envelope)
    bad_schema["schema"] = "unknown"
    checks += expect_reject(lambda:verify_envelope(bad_schema,trust),"unknown envelope schema")

    bad_algorithm = copy.deepcopy(envelope)
    bad_algorithm["algorithm"] = "unknown"
    checks += expect_reject(lambda:verify_envelope(bad_algorithm,trust),"signature algorithm")

    checks += expect_reject(lambda:parse_strict(b'{"a":1,"a":2}'),"duplicate JSON keys")

    malformed = make_manifest()
    malformed["records"][0]["path"] = "outside/file"
    checks += expect_reject(lambda:__import__("manifest").validate_manifest(malformed),"record outside selected scope")

    policy = {"trusted_keys":{kid:public.hex()},"revoked_keys":[],"minimum_epoch":13}
    checks += expect_reject(lambda:verify_envelope(envelope,policy),"policy floor advance")

    return checks, kid, public.hex(), envelope

def main():
    runs = []
    fixture = None
    for _ in range(10):
        count, kid, pub, env = one_run()
        assert count == 19
        runs.append({"assertions":count,"signature":"PASS","wrong_key":"REJECTED","revocation":"REJECTED","rollback":"REJECTED"})
        fixture = {"key_id":kid,"public_key":pub,"envelope":env}
    assert sum(x["assertions"] for x in runs) == 190
    pathlib.Path("repeated_runs.json").write_text(json.dumps(runs,indent=2)+"\n")
    pathlib.Path("fixture_public.json").write_text(json.dumps({"test_only":True,"key_id":fixture["key_id"],"public_key":fixture["public_key"],"minimum_epoch":12},indent=2)+"\n")
    pathlib.Path("signed_fixture.json").write_text(json.dumps(fixture["envelope"],indent=2)+"\n")
    actual_raw = json.loads(pathlib.Path("parent89j-actual-snapshot/manifest.json").read_text())
    actual_records = []
    for r in actual_raw["records"]:
        actual_records.append({"path":r["path"],"sha256":r["sha256"],"bytes":r["bytes"],"git_blob":r["git_blob"],"kind":r["kind"],"lfs_oid":r.get("lfs_oid")})
    actual_records.sort(key=lambda x:x["path"])
    actual_subs = sorted([{"path":x["path"],"commit":x["commit"],"tree":x["tree"],"url":x["url"],"manifest_sha256":x["manifest_sha256"]} for x in actual_raw["submodules"]],key=lambda x:x["path"])
    actual_manifest = {"schema":"recursive-source-manifest-v1","repository":"https://github.com/scottjoyner/knowledge","source_ref":"refs/heads/research/strata-factory-89f19-20261221","source_kind":"committed-git-tree","root_commit":actual_raw["commit"],"root_tree":actual_raw["tree"],"included_paths":actual_raw["include_paths"],"policy_epoch":12,"records":actual_records,"files":len(actual_records),"bytes":sum(r["bytes"] for r in actual_records),"submodules":actual_subs,"lfs_oids":sorted(r["lfs_oid"] for r in actual_records if r["kind"]=="git-lfs"),"multi_file_atomic_view":True,"production_authorized":False}
    actual_private = Ed25519PrivateKey.generate()
    actual_public = actual_private.public_key().public_bytes_raw()
    actual_kid = key_id(actual_public)
    actual_trust = {"trusted_keys":{actual_kid:actual_public.hex()},"revoked_keys":[],"minimum_epoch":12}
    actual_envelope = sign_manifest(actual_manifest,actual_private)
    actual_verify = verify_envelope(actual_envelope,actual_trust)
    pathlib.Path("actual_snapshot_signed_envelope.json").write_text(json.dumps(actual_envelope,indent=2)+"\n")
    pathlib.Path("actual_snapshot_test_public_key.json").write_text(json.dumps({"test_only":True,"key_id":actual_kid,"public_key":actual_public.hex(),"minimum_epoch":12,"manifest_sha256":actual_verify["manifest_sha256"]},indent=2)+"\n")
    print(json.dumps({"runs":10,"assertions":190,"valid_signature":"PASS","root_commit_tamper":"REJECTED","nested_submodule_commit_tamper":"REJECTED","submodule_tree_tamper":"REJECTED","LFS_identity_tamper":"REJECTED","record_removal":"REJECTED","scope_change":"REJECTED","wrong_key":"REJECTED","revoked_key":"REJECTED","epoch_rollback":"REJECTED","duplicate_JSON_keys":"REJECTED","actual_89J_snapshot_signature":"PASS","production_authorized":False,"promotion":"HOLD"},indent=2))

if __name__=="__main__":
    main()