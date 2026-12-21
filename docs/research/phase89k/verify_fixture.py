#!/usr/bin/env python3
"""Independent public-key verification of the signed real Phase 89J snapshot."""
import argparse, json, pathlib, sys
from manifest import verify_envelope, parse_strict
phase = pathlib.Path(__file__).resolve().parent
p89j = phase.parent / "phase89j"
sys.path.insert(0, str(p89j))
from git_snapshot_recursive import verify as verify_recursive_snapshot

def main():
    source = pathlib.Path("/home/scott/worktrees/strata-factory-89f19-20261221")
    snapshot_dir = p89j / "actual-strata-snapshot-89j"
    raw = json.loads((snapshot_dir / "manifest.json").read_text())
    envelope = parse_strict((phase / "actual_snapshot_signed_envelope.json").read_bytes())
    pubrec = parse_strict((phase / "actual_snapshot_test_public_key.json").read_bytes())
    trust = {
        "trusted_keys": {pubrec["key_id"]: pubrec["public_key"]},
        "revoked_keys": [],
        "minimum_epoch": pubrec["minimum_epoch"],
    }
    verified = verify_envelope(envelope, trust)
    checked = verify_recursive_snapshot(source, snapshot_dir)
    signed = envelope["manifest"]
    assert signed["root_commit"] == checked["commit"] == raw["commit"]
    assert signed["root_tree"] == checked["tree"] == raw["tree"]
    assert signed["files"] == len(checked["records"]) == raw["files"]
    assert signed["bytes"] == sum(x["bytes"] for x in checked["records"])
    expected_records = sorted([{"path":x["path"],"sha256":x["sha256"],"bytes":x["bytes"],"git_blob":x["git_blob"],"kind":x["kind"],"lfs_oid":x.get("lfs_oid")} for x in checked["records"]],key=lambda x:x["path"])
    expected_submodules = sorted([{"path":x["path"],"commit":x["commit"],"tree":x["tree"],"url":x["url"],"manifest_sha256":x["manifest_sha256"]} for x in checked["submodules"]],key=lambda x:x["path"])
    assert signed["records"] == expected_records
    assert signed["submodules"] == expected_submodules
    assert signed["lfs_oids"] == sorted(x["lfs_oid"] for x in expected_records if x["kind"] == "git-lfs")
    assert signed["included_paths"] == checked["include_paths"]
    assert signed["repository"] == "https://github.com/scottjoyner/knowledge"
    assert signed["source_ref"] == "refs/heads/research/strata-factory-89f19-20261221"
    assert signed["production_authorized"] is False
    assert pubrec["test_only"] is True
    assert verified["key_id"] == pubrec["key_id"]
    result = {
        "signature_verification": "PASS",
        "actual_recursive_snapshot_verification": "PASS",
        "root_commit": signed["root_commit"],
        "root_tree": signed["root_tree"],
        "files": signed["files"],
        "bytes": signed["bytes"],
        "policy_epoch": verified["policy_epoch"],
        "manifest_sha256": verified["manifest_sha256"],
        "key_id": verified["key_id"],
        "test_only_key": True,
        "private_key_persisted": False,
        "production_authorized": False,
    }
    (phase / "actual_snapshot_verification.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()