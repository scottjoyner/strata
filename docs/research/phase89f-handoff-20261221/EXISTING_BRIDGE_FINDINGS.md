# Phase 89F cross-system discovery update — existing SensorGraph/Magnitude bridge
Captured 2026-12-21 from read-only source/document inspection. No build, test, live DB query or DB write was performed in this update.

## Important correction: a substantial bridge already exists
The active Magnitude worktree contains a typed SensorGraph evidence adapter and source-bound Strata journal export. Do not design a second envelope or parallel receipt system without first building on these APIs.
Worktree: /tmp/magnitude-lineage-recovery.ewIESJ
Branch: recovery/strata-checkpoint-placement-20261219
HEAD: 9b6e6ba10e9ada81ad72d5ccf8c3c02d910ca576

### Existing adapter
File: inference/strata-knowledge/src/sensorgraph.rs
Type: SensorGraphSourceEvidenceV1
Schema: sensorgraft.strata-source-evidence.v1
Fields: source, source_id, namespace, query_identity, source_version, snapshot_id, evidence_receipt, value, trust.
Validation: serde deny_unknown_fields; bounds schema/source/id/version/value/namespace/trust; recomputes evidence_receipt via domain-separated SHA-256 over source_id, source_version, query_identity, snapshot_id and value; validates again at conversion to SourcePin.
Trust is explicitly source-reported-unverified. The digest proves envelope integrity/recomputation, NOT source authenticity, trusted query execution, or live DB provenance.
Existing checked fixture source ID 101, version 41, namespace observations, value 3. Fixture is checked producer evidence, not proof of a live SensorGraph endpoint.

### Existing Magnitude/Strata types
File: inference/strata-knowledge/src/pinned.rs
SourcePin includes query_identity, monotonically increasing version, snapshot_id, evidence_receipt, and typed value. PinnedBinding is a BTreeMap<u32, SourcePin>. Fingerprinting commits plan ID, binding count/order, source IDs, source identity/version/snapshot/receipt and value. SessionId is deterministic from plan ID plus initial provenance fingerprint; source updates do not change session identity.
File: src/incremental.rs
IncrementalReceipt commits session ID, plan ID, generation, changed source/version, previous/next provenance fingerprints, recomputed/reused node counts, affected outputs, state fingerprint and native DispatchReceipt.
SessionVerificationReceipt commits session, generation, identity/current provenance and execution receipt.
File: src/journal.rs
ReceiptJournal is append-only SHA-256 hash-chained STRJNL01; strict recovery rejects corrupt/torn tails, bounded capsule/journal/record sizes, exclusive writer lock, mode 0600; append_session/checkpoint persists plan, source pins, witness and generation. Export pages are independently re-read and replay-verified before export.
JournalExportRecord includes sequence, receipt ID, previous/frame hashes, plan ID, session ID, provenance fingerprint, generation, instruction/output counts, source versions, capsule digest and base64 capsule. Export schema is magnitude.strata.journal-export.v2; read-only and production_admission=false / hardware_execution_authenticated=false markers are included.
Example: examples/phase104_receipt_export.rs creates a source-bound 2,048-node DAG, parses a checked SensorGraph fixture, binds source ID 101, makes two durable checkpoints, updates another source, and exports two verified journal records. It uses a new output journal path and a fixture by default; DO NOT run against a live DB or existing journal.

## Existing cross-boundary qualification documented in UPSTREAM.md (historical; not rerun in this session)
Phase 104C: SensorGraph producer worktree 118/118 tests; Strata 53/53 library + 26/26 dispatch; AssistX 27/27; cross-project 2,048-node Rust journal export collected through a local bearer-auth endpoint, SHA-256 chain checked, HMAC-archived, imported twice into disposable Neo4j; idempotency and source evidence retained; no authority nodes. Caveat: live SensorGraph endpoint was not contacted; source evidence was checked fixture, not live query.
Phase 104D (Dec 10, 2026): Strata 53 + 26 tests, all 72 debug DAG configurations matched full recomputation; median per-configuration p50 speedups 2.95x (128 nodes), 4.66x (512), 3.29x (2048). Debug-only, noisy tails, no release claim. Real Rust-generated STRCAP04 export fixture used in AssistX collector; independent capsule metadata and SHA-256 frame chain check, HMAC archive, idempotent projection into disposable graph. Two AssistX test commits recorded: 079d4bd46a17ec54956c180613703305ee6bdda3 and 78087e5a670b6be47001e48b9afbf52121f126cc. A loopback-only disposable Neo4j 5.26 test container was used; full suite 23/23, then disposable graph empty and container/password removed. No production graph modified.
Magnitude facade exported SessionId and adapter, but full cargo check -p magnitude-engine failed upstream spirv-tools-sys C++ compilation before checking engine crate; standalone facade compile succeeded. Historical results, not independently verified in this session.
Source of this historical record: inference/strata-knowledge/UPSTREAM.md sections Phase 104C, Phase 104C qualification snapshot, Phase 104D.

## Revised architecture recommendation
Reuse the existing typed envelope and journal export rather than adding a duplicate event schema. Add a projection adapter that consumes JournalExportBatch after the read-only archive export is authenticated and independently checked. Keep fields separated:
- Integrity: source envelope digest, capsule digest, frame-chain hashes, journal head.
- Authenticity: exporter identity, transport authorization, HMAC/signature key identity and trust root; never infer from SHA-256 alone.
- Semantic correctness: replay-verified Strata capsule and independently checked SensorGraph query/source evidence.
- Authority: task/production binding and owner authorization remain separate gates; existing export explicitly marks task_binding_required and production_admission false.

Recommended projection ledger:
(consumer_namespace, source_journal_id, sequence) unique; also enforce receipt_id uniqueness. Store previous_hash and frame_hash, capsule digest, plan/session/generation, provenance fingerprint, source revision tuples and projection status. A duplicate sequence+same digest is idempotent. Same key with different digest is a hard conflict. Out-of-order pages remain pending; advance contiguous cursor only after commit and exact read-back. Persist consumer checkpoint in its own transaction, reconcile from source journal on restart. Preserve source-side journal as authority; graph projection can be rebuilt.
No secrets, full capsule bytes or large computation payloads in graph properties; keep payload in Strata archive and use content references.

## Next steps after resource admission
1. Reconnect existing Hermes SensorGraph MCP and obtain bounded read-only sg_status, sg_watermark, targeted indexed evidence record and independent snapshot identity. Exact SG_ARCHIVE_DB/SG_COORD_DB remain operator-configured and not disclosed; do not guess.
2. Compare live envelope to SensorGraphSourceEvidenceV1; require source query identity/snapshot/watermark and explicit trust status. Never relabel existing fixture trust as authenticated.
3. Audit existing AssistX consumer code/tests and its HMAC archive/receipt dedupe contract before modifying anything.
4. Add only the graph-projection cursor/idempotency adapter around existing JournalExportBatch. Test duplicate, conflicting digest, lost ACK, partial page, gaps/out-of-order, restart, tamper, source update and quarantine.
5. Use disposable graph staging only; do not touch live SensorGraph/Neo4j until independent owner-approved cutover.
6. Run no tests/builds while swap admission is critical.

## Resource and worktree holds
Latest read-only resource probe during this session: MemAvailable 32,391,968 kB; SwapFree 180 kB; SwapTotal 8,388,604 kB; I/O full avg300 2.38%. Compute remains HOLD.
SensorGraph MCP processes 12201/12203 remain running; PIDs are transient. No live DB query in this update. Magnitude working tree contains extensive pre-existing untracked scratch; preserve it. FleetGraph-RS is separate from SensorGraph SQLite and separate from Neo4j.