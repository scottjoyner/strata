#!/usr/bin/env python3
import hashlib
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading

from policy_store import PolicyStore, PolicyReject

def check(ok, label):
    if not ok:
        raise AssertionError(label)

def expect_reject(fn, label, expected=None):
    try:
        fn()
    except PolicyReject as exc:
        if expected:
            check(str(exc) == expected, label + "-reason")
        return 1
    raise AssertionError(label + "-accepted")

def new_pair(root, name, initial, pins, approved=None):
    root = pathlib.Path(root) / name
    root.mkdir(parents=True)
    db = root / "policy.sqlite"
    witness = root / "policy.witness.json"
    store = PolicyStore(db, witness, initial_epoch=initial, initial_pins=pins, approved_additions=approved)
    return root, db, witness, store

def one_run(root):
    assertions = 0
    pinned = hashlib.sha256(b"phase89k-test-public-key").hexdigest()
    approved = hashlib.sha256(b"separately-approved-rotation-key").hexdigest()
    _, db, witness, s = new_pair(root, "basic", 12, [pinned], [approved])

    state, seq, tip = s.verify()
    check(state["minimum_epoch"] == 12 and state["generation"] == 0, "genesis")
    assertions += 1

    a = s.apply("floor-13", "advance-minimum-epoch", {"minimum_epoch": 13}, 0)
    check(a["state"]["minimum_epoch"] == 13 and a["state"]["generation"] == 1, "epoch-advance")
    assertions += 1

    # An identical event ID and payload is idempotent; it cannot create a new sequence.
    replay = s.apply("floor-13", "advance-minimum-epoch", {"minimum_epoch": 13}, 0)
    check(replay["idempotent"] and replay["sequence"] == 2, "event-idempotency")
    assertions += 1

    expect_reject(lambda: s.apply("floor-13", "advance-minimum-epoch", {"minimum_epoch": 14}, 1),
                  "event-id-conflict", "event-id-conflict")
    assertions += 1

    expect_reject(lambda: s.apply("stale", "advance-minimum-epoch", {"minimum_epoch": 14}, 0),
                  "stale-generation", "stale-controller-generation")
    assertions += 1

    expect_reject(lambda: s.apply("rollback", "advance-minimum-epoch", {"minimum_epoch": 12}, 1),
                  "epoch-rollback", "epoch-must-increase")
    assertions += 1

    # No key may be pinned unless it is in the separately supplied approval set.
    expect_reject(lambda: s.apply("unauthorized-pin", "pin-key", {"key_id": hashlib.sha256(b"random").hexdigest()}, 1),
                  "unapproved-pin", "key-not-preapproved")
    assertions += 1

    p = s.apply("approved-pin", "pin-key", {"key_id": approved}, 1)
    check(approved in p["state"]["pinned_keys"] and p["state"]["trust_revision"] == 1, "approved-key-pin")
    assertions += 1

    r = s.apply("revoke-old", "revoke-key", {"key_id": pinned}, 2)
    check(pinned in r["state"]["revoked_keys"] and r["state"]["trust_revision"] == 2, "key-revocation")
    assertions += 1

    expect_reject(lambda: s.apply("repin-revoked", "pin-key", {"key_id": pinned}, 3),
                  "re-pinned-revoked", "revoked-key-cannot-be-repinned")
    assertions += 1

    expect_reject(lambda: s.apply("unrevoke", "unrevoke-key", {"key_id": pinned}, 3),
                  "unrevoke-unsupported", "unknown-policy-event")
    assertions += 1

    state2, seq2, tip2 = s.verify()
    check(seq2 == 4 and state2["minimum_epoch"] == 13 and state2["revoked_keys"] == [pinned], "restart-readback")
    assertions += 1

    # Concurrency: two writers using one controller generation; only one wins.
    base_generation = state2["generation"]
    barrier = threading.Barrier(2)
    outcomes = []
    lock = threading.Lock()
    def writer(label, epoch):
        try:
            local = PolicyStore(db, witness, initial_epoch=12, initial_pins=[pinned], approved_additions=[approved])
            barrier.wait(timeout=5)
            result = local.apply(label, "advance-minimum-epoch", {"minimum_epoch": epoch}, base_generation)
            value = ("PASS", result["state"]["minimum_epoch"])
        except PolicyReject as exc:
            value = ("HOLD", str(exc))
        with lock:
            outcomes.append(value)
    threads = [
        threading.Thread(target=writer, args=("concurrent-a", 14)),
        threading.Thread(target=writer, args=("concurrent-b", 15)),
    ]
    for t in threads: t.start()
    for t in threads: t.join(timeout=15)
    check(all(not t.is_alive() for t in threads), "concurrency-terminated")
    check(sum(x[0] == "PASS" for x in outcomes) == 1, "single-concurrency-winner")
    check(sum(x == ("HOLD", "stale-controller-generation") for x in outcomes) == 1, "stale-writer-held")
    assertions += 3

    # A changed journal body must be rejected by the hash-chain verifier.
    _, tdb, twit, tamper = new_pair(root, "tamper", 5, [pinned])
    tamper.apply("bump", "advance-minimum-epoch", {"minimum_epoch": 6}, 0)
    c = sqlite3.connect(tdb)
    c.execute("UPDATE events SET body_json=? WHERE sequence=2", ('{"tampered":true}',))
    c.commit(); c.close()
    expect_reject(lambda: PolicyStore(tdb, twit), "journal-tamper", "journal-event-id")
    assertions += 1

    # Restore an older database but leave the separately stored witness at the new tip.
    rb_root, rb_db, rb_wit, rb = new_pair(root, "rollback-db", 20, [pinned])
    rb.apply("floor-21", "advance-minimum-epoch", {"minimum_epoch": 21}, 0)
    rb.apply("floor-22", "advance-minimum-epoch", {"minimum_epoch": 22}, 1)
    backup = rb_root / "old.sqlite"
    # Backup taken at current epoch 22; capture it, advance once more, then restore old DB.
    c = sqlite3.connect(rb_db); old = sqlite3.connect(backup)
    c.backup(old); old.close(); c.close()
    rb.apply("floor-23", "advance-minimum-epoch", {"minimum_epoch": 23}, 2)
    shutil.copy2(backup, rb_db)
    expect_reject(lambda: PolicyStore(rb_db, rb_wit), "database-rollback", "witness-diverged-or-rollback")
    assertions += 1

    # Crash after witness update but before SQLite commit: next startup must HOLD.
    crash_root = pathlib.Path(root) / "crash"
    crash_root.mkdir()
    crash_db = crash_root / "policy.sqlite"
    crash_witness = crash_root / "policy.witness.json"
    PolicyStore(crash_db, crash_witness, initial_epoch=30, initial_pins=[pinned])
    snippet = (
        "from policy_store import PolicyStore; import sys; "
        "s=PolicyStore(sys.argv[1],sys.argv[2],initial_epoch=30,initial_pins=[sys.argv[3]]); "
        "s.apply('crash-event','advance-minimum-epoch',{'minimum_epoch':31},0,fault_after_witness=True)"
    )
    proc = subprocess.run([sys.executable, "-c", snippet, str(crash_db), str(crash_witness), pinned],
                          cwd=pathlib.Path(__file__).resolve().parent, capture_output=True)
    check(proc.returncode == 86, "crash-injection")
    expect_reject(lambda: PolicyStore(crash_db, crash_witness, initial_epoch=30, initial_pins=[pinned]),
                  "crash-window-detected", "witness-diverged-or-rollback")
    assertions += 2

    # Missing witness is a hard HOLD.
    missing_root = pathlib.Path(root) / "missing-witness"
    missing_root.mkdir()
    mdb = missing_root / "policy.sqlite"
    mwit = missing_root / "witness.json"
    PolicyStore(mdb, mwit, initial_epoch=1, initial_pins=[pinned])
    mwit.unlink()
    expect_reject(lambda: PolicyStore(mdb, mwit), "missing-witness", "witness-missing-or-unsafe")
    assertions += 1

    return assertions

def main():
    results = []
    with tempfile.TemporaryDirectory(prefix="phase89l-") as tmp:
        for i in range(10):
            count = one_run(pathlib.Path(tmp) / ("run-" + str(i)))
            check(count == 20, "assertion-count")
            results.append({"run": i + 1, "assertions": count, "status": "PASS"})
        print(json.dumps({
            "phase": "89L",
            "runs": len(results),
            "assertions": sum(x["assertions"] for x in results),
            "transactional_policy_updates": "PASS",
            "generation_CAS": "PASS",
            "idempotent_event_replay": "PASS",
            "monotonic_epoch_floor": "PASS",
            "key_revocation_monotonic": "PASS",
            "approved_key_rotation": "PASS",
            "journal_tampering": "REJECTED",
            "database_rollback_with_external_witness": "REJECTED",
            "crash_between_witness_and_database_commit": "FAIL_CLOSED",
            "missing_witness": "REJECTED",
            "production_authorized": False,
            "external_hardware_or_remote_anchor": "NOT_IMPLEMENTED",
            "promotion": "HOLD"
        }, indent=2))
        pathlib.Path("repeated_runs.json").write_text(json.dumps(results, indent=2) + "\n")

if __name__ == "__main__":
    main()