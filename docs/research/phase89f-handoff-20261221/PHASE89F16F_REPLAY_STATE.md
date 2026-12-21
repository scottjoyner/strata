# Phase 89F.16F — Durable SensorGraph evidence replay and session registry
Status: state-machine specification from static source review. Not implemented or tested. It is intentionally separate from the signed envelope parser.

## Protected identity tuple
An accepted stream is keyed by (issuer_id, key_id, key_epoch, namespace, source_id, session_id_hash, session_epoch). The caller must bind issuer/key identity to the configured trust policy and a separately provisioned session registry. Never key only on source_id or session_id_hash.

## Durable state
Per stream persist: highest_accepted_source_sequence, accepted_envelope_digest, accepted_result_digest, snapshot_id, transaction_id, source_version, policy_epoch, session status, last accepted timestamp, and a monotonic consumer revision. Persist uniqueness on (stream_key, source_sequence) and (stream_key, transaction_id). Include a source/consumer schema version.
Store an immutable receipt row for every accepted sequence with exact envelope digest and acceptance verdict. Keep the current stream-head row as a transactional index, not as the only retained evidence. Receipts must survive process restart and be backed up/anchored independently if rollback detection across restored databases is required.

## Acceptance algorithm (single transaction)
1. Parse strict canonical envelope; enforce byte/field bounds.
2. Load active issuer policy and session epoch from trusted registries; verify Ed25519 signature, audience, namespace, time window and key epoch.
3. Verify the result bytes against the signed result digest/schema; this only proves correspondence to the signed statement, not source DB truth.
4. Begin a serializable/strongly isolated transaction; lock the stream-head row or use compare-and-swap on its revision.
5. Look up (stream_key, source_sequence). If exact envelope digest already accepted, return the stored ACK (idempotent duplicate). If same sequence has a different digest, reject as FORK_CONFLICT, quarantine stream and preserve both conflicting evidence envelopes for audit.
6. If sequence < highest sequence, reject as STALE_REPLAY. If sequence > highest, accept only under the source's declared sequence semantics. If sequence is guaranteed contiguous for this stream, require exactly highest+1 and record gaps as pending; otherwise allow monotonic jumps but require a signed previous-receipt/chain anchor to prove no fork. Do not invent continuity semantics.
7. Check transaction_id uniqueness. Same transaction ID + same envelope digest is idempotent; same transaction ID + different digest is a transaction identity conflict.
8. Validate version monotonicity and snapshot rules. A source_version rollback is rejected. Same version with different snapshot/result/query digest is a conflict. A newer version is not automatically proof of source snapshot consistency.
9. Validate session_id_hash/session_epoch against a trusted session registry with active/revoked state, issuer binding, creation and expiry. Old session epochs cannot be revived by a newly signed envelope.
10. Insert immutable accepted receipt, update stream head with compare-and-swap and commit atomically. ACK only after commit and read-back of exact receipt identity/digest.
11. On lost ACK, exact replay resolves to stored receipt. Never advance head before commit. A conflict produces no success ACK.

## Concurrency and recovery
Concurrent equal sequence: one transaction wins; the other observes identical envelope digest and returns the same ACK, or detects different digest and rejects/quarantines.
Crash before commit: no receipt or stream-head update visible.
Crash after commit before ACK: exact retry returns stored ACK.
Database backup rollback: compare database head against an independently stored monotonic anchor (owner-signed checkpoint, remote append-only journal, or protected hardware-backed monotonic source). A head stored only in the same rollbackable database does not detect restoration of an older whole-database backup.
Key rotation: explicit owner-signed rotation statement binds old key ID/epoch to new key ID/epoch and effective sequence/time. Revocation blocks future acceptance; prior receipts retain their historical verification status and key reference. Emergency revocation policy must define whether old signatures are re-evaluated or retained as accepted-at-time evidence.

## Important distinction: signature freshness vs source continuity
Observed_at/expires_at only provide a bounded time window. They do not establish newest sequence. Source_sequence is replay protection only when compared to durable accepted state. Session_epoch must be compared to durable owner-authorized session state. Snapshot ID is a signed digest over declared body fields, not a database isolation token. Query replay requires the exact query, parameters, pinned database snapshot and independently reproduced result.

## Acceptance tests
- Exact duplicate envelope => same durable ACK and no duplicate row.
- Same sequence, different valid signature/body => fork conflict and quarantine.
- Lower sequence => stale replay.
- Higher sequence with allowed gap => accepted only if signed chain/semantics support it; otherwise pending/rejected.
- Equal source version + altered snapshot/result/query => conflict.
- Lower source version => rejected.
- Reused transaction ID with different body => conflict.
- Expired/revoked session epoch => rejected even when signature valid.
- Concurrent sequence race => exactly one canonical accepted event.
- Commit/ACK interruption => no lost acknowledged events and exact retry recovers.
- Restore older DB backup => external monotonic anchor detects rollback.
- Key rotation/revocation => deterministic handling of historical and future receipts.
- Policy change during ingest => transaction pins one immutable policy epoch.
- Snapshot id mismatch / signature valid but altered result => rejected.

## New local source commit reviewed
HEAD at inspection: 16e1f695286616919edcd0f5e1494b0e7af0ebd3 (`WIP: expose SensorGraph v2 verifier and golden vector`). It exposes SensorGraphEvidence*V2 through crate public exports and adds fixture `sensorgraft_graph_query_evidence_v2.json` plus test `verifies_independent_python_golden_vector`. Fixture says `SYNTHETIC_TEST_VECTOR_ONLY`; it uses a test public key and one synthetic row, not live SensorGraph evidence. The claim `verified_by_python_cryptography=true` is fixture metadata; the independent Rust test checks signature/result but no Python producer source was found in this commit diff. Do not report producer-side Python verification as independently reproduced without its script/source.

## Resource and custody
Latest inspected resource: MemAvailable 31,624,224 kB; SwapFree 624 kB; IO full avg300 8.62%. Heavy tests remain HOLD. SensorGraph MCP processes 12201/12203 observed running only; no query or DB mutation. Magnitude working tree now HEAD 16e1f695; preserve all pre-existing untracked scratch. AssistX HEAD 12f8334... and untracked test artifact preserved.