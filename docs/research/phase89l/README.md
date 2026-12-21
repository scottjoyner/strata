# Phase 89L — Durable trust policy state and rollback detection

**Research qualification: PASS. Phase 89K integration: PASS. Production trust enrollment: NOT DONE. Promotion: HOLD.**

## Objective
Move beyond a detached signed manifest to a durable state machine that controls pinned keys, monotonic revocation, the minimum accepted snapshot epoch, and controller generations. The store must fail closed on stale writers, journal tampering, missing witness state, database rollback, and interruption between witness and database commit.

## State and journal
A SQLite database stores the current policy state plus an append-only event sequence. Each canonical event includes its unique event ID, kind, payload, resulting policy state and generation. The event hash commits to the previous event hash, providing a verifiable chain. Policy updates execute under BEGIN IMMEDIATE with an expected-generation compare-and-swap.

Supported transitions:
- Advance the minimum accepted snapshot epoch (strictly upward only).
- Pin a new key only when its key ID is present in a separately supplied approved-additions set.
- Revoke a currently pinned key; revocation is monotonic and cannot be undone or re-pinned.
- Idempotent replay of the same event ID and identical event payload.

Each committed policy state has a detached local witness containing the journal sequence, tip hash and state digest. The witness is atomically replaced and fsynced before the SQLite transaction commits. This ordering is fail-closed: a crash after witness update but before database commit makes the witness lead the database, and restart refuses service rather than silently reverting the policy. A durable directory entry fsync follows the witness rename.
## Qualification
Ten independent temporary stores, 20 assertions per run: **200/200 PASS**.
- Genesis and restart readback.
- Minimum epoch increase; stale controller generation rejected; epoch decrease rejected.
- Duplicate event replay idempotent; conflicting replay rejected.
- Unapproved key pin rejected; approved pin accepted.
- Key revocation persisted; re-pin and unrevoke rejected.
- Concurrent writers using one generation produce exactly one winner and one stale-writer rejection.
- Journal mutation rejected by hash-chain verification.
- Database restored to an older state while witness remains current is rejected.
- Crash after witness write and before DB commit is detected and held on restart.
- Missing witness is rejected.

## Phase 89K integration
The actual Phase 89K Ed25519-signed manifest for the 111-file Knowledge snapshot was accepted under its explicitly test-only public key at minimum epoch 12. Phase 89L advanced the floor to 13, persisted revocation of that test key, restarted and re-read the policy. Thereafter the same signature was rejected as key-revoked. A separate verification with the key still allowed but floor 13 rejected the epoch-12 manifest as epoch-rollback. No production key was enrolled or revoked.
## Security limitations
The witness is a separate file on the same host/filesystem as SQLite. This detects a restored old database while the newer witness remains intact, but an attacker able to roll back or replace both the database and witness can defeat it. This is not a hardware monotonic counter, remote transparency log, TPM-backed state, or distributed consensus mechanism. Production anti-rollback requires an independently protected witness (remote control plane, hardware monotonic counter, or equivalent) plus operator/key governance.

The hash-chained journal detects edits relative to its current tip but is not a digital signature on each event and does not authenticate the device. The approved-additions list is supplied by the caller; its own provenance must be rooted externally. SQLite FULL synchronous and WAL are local durability controls only. Network filesystems and multi-host writers are not qualified. No production services, keys, or repository default branches were modified.

## Reproduction
Run python3 qualify.py for ten isolated local runs. Run python3 integrate_89k.py to exercise the Phase 89K test-signed snapshot with the Phase 89L policy transitions. Requirements: Python 3.14 standard library and the Phase 89K manifest.py module one directory above.