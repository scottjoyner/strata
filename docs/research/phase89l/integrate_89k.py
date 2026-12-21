#!/usr/bin/env python3
import json
import pathlib
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = pathlib.Path(__file__).resolve().parents[1]
P89K = ROOT / "phase89k"
sys.path.insert(0, str(P89K))
from policy_store import PolicyStore, PolicyReject
from manifest import verify_envelope, Reject

def check(ok, label):
    if not ok:
        raise AssertionError(label)

def main():
    pub = json.loads((P89K / "actual_snapshot_test_public_key.json").read_text())
    envelope = json.loads((P89K / "actual_snapshot_signed_envelope.json").read_text())
    kid = pub["key_id"]
    key_hex = pub["public_key"]
    public = bytes.fromhex(key_hex)
    check(len(public) == 32, "public-key-size")
    check(pub["test_only"] is True, "test-key-label")

    with tempfile.TemporaryDirectory(prefix="phase89l-89k-") as temp:
        db = pathlib.Path(temp) / "policy.sqlite"
        witness = pathlib.Path(temp) / "policy.witness.json"
        store = PolicyStore(db, witness, initial_epoch=12, initial_pins=[kid])
        state, seq, tip = store.verify()
        check(state["minimum_epoch"] == 12 and kid in state["pinned_keys"], "initial-test-pin")

        # Before revocation, the signed real snapshot is accepted under an explicitly test-only policy.
        accepted = verify_envelope(envelope, {
            "trusted_keys": {kid: key_hex},
            "revoked_keys": [],
            "minimum_epoch": 12,
        })
        check(accepted["key_id"] == kid, "89k-test-signature-accepted")

        advanced = store.apply("advance-floor-13", "advance-minimum-epoch", {"minimum_epoch": 13}, 0)
        check(advanced["state"]["minimum_epoch"] == 13, "monotonic-floor")
        revoked = store.apply("revoke-89k-test-key", "revoke-key", {"key_id": kid}, 1)
        check(kid in revoked["state"]["revoked_keys"], "persisted-key-revocation")
        restored, seq, tip = store.verify()
        check(restored["generation"] == 2 and restored["trust_revision"] == 1, "policy-restart-readback")

        trust = {
            "trusted_keys": {kid: key_hex},
            "revoked_keys": restored["revoked_keys"],
            "minimum_epoch": restored["minimum_epoch"],
        }
        try:
            verify_envelope(envelope, trust)
        except Reject as exc:
            check(str(exc) == "key-revoked", "revoked-test-signature-denied")
        else:
            raise AssertionError("revoked key was accepted")

        # With revocation absent, the durable floor still rejects the older signed epoch.
        try:
            verify_envelope(envelope, {
                "trusted_keys": {kid: key_hex},
                "revoked_keys": [],
                "minimum_epoch": 13,
            })
        except Reject as exc:
            check(str(exc) == "epoch-rollback", "stale-signed-epoch-denied")
        else:
            raise AssertionError("epoch rollback accepted")

        result = {
            "actual_phase89k_snapshot_signature": "PASS_BEFORE_TEST_REVOCATION",
            "test_key_id": kid,
            "policy_generation": restored["generation"],
            "minimum_epoch": restored["minimum_epoch"],
            "trust_revision": restored["trust_revision"],
            "revoked_keys": restored["revoked_keys"],
            "restart_readback": "PASS",
            "revoked_signature": "REJECTED",
            "stale_epoch_without_revocation": "REJECTED",
            "production_authorized": False,
            "test_key_added_to_production_trust": False,
        }
        (pathlib.Path(__file__).resolve().parent / "actual_phase89k_integration.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()