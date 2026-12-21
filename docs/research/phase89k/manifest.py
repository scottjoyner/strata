"""Ed25519-bound recursive source snapshot manifest. Research-only reference."""
import base64
import hashlib
import json
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"magnitude-recursive-snapshot-manifest-v1\0"
SCHEMA = "phase89k-signed-snapshot-v1"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
GIT_OID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")

class Reject(Exception):
    pass

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def key_id(public_bytes):
    return sha256(public_bytes)

def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Reject("duplicate-json-key")
        result[key] = value
    return result

def parse_strict(raw):
    try:
        return json.loads(raw, object_pairs_hook=reject_duplicates)
    except Reject:
        raise
    except Exception as exc:
        raise Reject("invalid-json") from exc

def safe_relpath(path):
    if not isinstance(path, str) or not path or path.startswith("/"):
        return False
    parts = path.split("/")
    return all(part not in ("", ".", "..") for part in parts)
def validate_manifest(m):
    if not isinstance(m, dict) or m.get("schema") != "recursive-source-manifest-v1":
        raise Reject("manifest-schema")
    if not isinstance(m.get("repository"), str) or not m["repository"].startswith(("https://", "ssh://")) or any(c.isspace() for c in m["repository"]):
        raise Reject("repository-identity")
    if not isinstance(m.get("source_ref"), str) or not m["source_ref"].startswith(("refs/heads/", "refs/tags/")):
        raise Reject("source-ref")
    if not GIT_OID.fullmatch(m.get("root_commit", "")):
        raise Reject("root-commit")
    if not GIT_OID.fullmatch(m.get("root_tree", "")):
        raise Reject("root-tree")
    epoch = m.get("policy_epoch")
    if type(epoch) is not int or epoch < 1:
        raise Reject("policy-epoch")
    paths = m.get("included_paths")
    if not isinstance(paths, list) or not paths or paths != sorted(set(paths)):
        raise Reject("included-paths")
    if not all(safe_relpath(path) for path in paths):
        raise Reject("unsafe-included-path")
    def within_scope(path):
        return paths == ["."] or any(path == prefix or path.startswith(prefix.rstrip("/") + "/") for prefix in paths)
    records = m.get("records")
    if not isinstance(records, list):
        raise Reject("records")
    if type(m.get("files")) is not int or m["files"] != len(records):
        raise Reject("manifest-file-count")
    if type(m.get("bytes")) is not int or m["bytes"] < 0:
        raise Reject("manifest-byte-count")
    if any(not isinstance(r, dict) for r in records):
        raise Reject("invalid-record")
    names = [r.get("path") for r in records]
    if len(names) != len(records) or len(names) != len(set(names)):
        raise Reject("duplicate-or-invalid-record")
    if any(type(r.get("bytes")) is not int or r["bytes"] < 0 for r in records):
        raise Reject("record-size")
    if m["bytes"] != sum(r["bytes"] for r in records):
        raise Reject("manifest-accounting")
    if not all(safe_relpath(name) for name in names):
        raise Reject("unsafe-record-path")
    if not all(within_scope(name) for name in names):
        raise Reject("record-outside-scope")
    if names != sorted(names):
        raise Reject("record-order")
    for r in records:
        if not GIT_OID.fullmatch(r.get("git_blob", "")):
            raise Reject("git-blob")
        if not HEX64.fullmatch(r.get("sha256", "")):
            raise Reject("content-sha256")
        if type(r.get("bytes")) is not int or r["bytes"] < 0:
            raise Reject("record-size")
        if r.get("kind") not in ("file", "symlink-text", "git-lfs"):
            raise Reject("record-kind")
        if r["kind"] == "git-lfs" and not HEX64.fullmatch(r.get("lfs_oid", "")):
            raise Reject("lfs-oid")
        if r["kind"] != "git-lfs" and r.get("lfs_oid") is not None:
            raise Reject("unexpected-lfs-oid")
    subs = m.get("submodules")
    if not isinstance(subs, list):
        raise Reject("submodules")
    subpaths = [x.get("path") for x in subs if isinstance(x, dict)]
    if len(subpaths) != len(subs) or len(subpaths) != len(set(subpaths)):
        raise Reject("duplicate-submodule")
    if subpaths != sorted(subpaths) or not all(safe_relpath(p) for p in subpaths):
        raise Reject("submodule-paths")
    if not all(within_scope(path) for path in subpaths):
        raise Reject("submodule-outside-scope")
    for x in subs:
        if not GIT_OID.fullmatch(x.get("commit", "")):
            raise Reject("submodule-commit")
        if not GIT_OID.fullmatch(x.get("tree", "")):
            raise Reject("submodule-tree")
        if not isinstance(x.get("url"), str) or not x["url"]:
            raise Reject("submodule-url")
        if not HEX64.fullmatch(x.get("manifest_sha256", "")):
            raise Reject("submodule-manifest-hash")
    expected_lfs = sorted(r["lfs_oid"] for r in records if r["kind"] == "git-lfs")
    actual_lfs = m.get("lfs_oids")
    if actual_lfs != expected_lfs:
        raise Reject("lfs-index-mismatch")
    if m.get("multi_file_atomic_view") is not True:
        raise Reject("not-immutable-tree")
    if m.get("production_authorized") is not False:
        raise Reject("production-scope")
    if m.get("source_kind") != "committed-git-tree":
        raise Reject("source-kind")
    return True

def envelope_digest(manifest):
    validate_manifest(manifest)
    return sha256(canonical(manifest))
def sign_manifest(manifest, private_key):
    validate_manifest(manifest)
    body = canonical(manifest)
    signature = private_key.sign(DOMAIN + body)
    public = private_key.public_key().public_bytes_raw()
    kid = key_id(public)
    return {
        "schema": SCHEMA,
        "algorithm": "Ed25519",
        "key_id": kid,
        "manifest": manifest,
        "manifest_sha256": sha256(body),
        "signature": base64.b64encode(signature).decode("ascii"),
    }

def verify_envelope(envelope, trust):
    if not isinstance(envelope, dict) or envelope.get("schema") != SCHEMA:
        raise Reject("envelope-schema")
    if envelope.get("algorithm") != "Ed25519":
        raise Reject("signature-algorithm")
    kid = envelope.get("key_id")
    if not isinstance(trust, dict):
        raise Reject("trust-policy")
    revoked = trust.get("revoked_keys")
    pinned = trust.get("trusted_keys")
    floor = trust.get("minimum_epoch")
    if not isinstance(revoked, list) or not isinstance(pinned, dict) or type(floor) is not int or floor < 1:
        raise Reject("trust-policy")
    if kid in revoked:
        raise Reject("key-revoked")
    public_hex = pinned.get(kid)
    if not isinstance(public_hex, str) or not HEX64.fullmatch(public_hex):
        raise Reject("key-not-pinned")
    public = bytes.fromhex(public_hex)
    if key_id(public) != kid:
        raise Reject("key-id-mismatch")
    manifest = envelope.get("manifest")
    validate_manifest(manifest)
    body = canonical(manifest)
    if envelope.get("manifest_sha256") != sha256(body):
        raise Reject("manifest-digest-mismatch")
    epoch = manifest["policy_epoch"]
    if epoch < floor:
        raise Reject("epoch-rollback")
    try:
        signature = base64.b64decode(envelope.get("signature", ""), validate=True)
        Ed25519PublicKey.from_public_bytes(public).verify(signature, DOMAIN + body)
    except Exception as exc:
        raise Reject("signature-invalid") from exc
    return {"manifest_sha256": sha256(body), "key_id": kid, "policy_epoch": epoch}