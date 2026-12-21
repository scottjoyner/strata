# Phase 89F.16B — Journal page continuity and projection ledger
Status: implementation-level design from static inspection only. No tests, builds, service changes or live database operations.

## Source behavior confirmed
Source: inference/strata-knowledge/src/journal.rs, ReceiptJournal::export_batch / capture_export_snapshot / render_export_snapshot.
- export_batch(after_sequence, limit) accepts an exclusive cursor; sequence numbering is one-based.
- anchor_hash is the chain hash of record after_sequence, or 32 zero bytes when after_sequence=0.
- next_sequence = after_sequence + exported record count. It is the last included sequence, not the next sequence to request. The next request passes this value as after_sequence.
- batch_head is the last record chain_hash, or anchor_hash for an empty page.
- journal_head is the captured source-journal head; complete means next_sequence equals the record count at this captured head.
- every selected frame is re-read, checked against header metadata, receipt SHA-256 and domain-separated frame hash; each capsule is replayed via replay_capsule_snapshot before rendering.
- export is a bounded snapshot page, max 256 frames and 4 MiB capsule bytes per page. Page calls are separate snapshots; the source journal may grow between calls.
- the wire schema includes no stable source_journal_id. A zero genesis anchor is not globally unique.

## Stable source identity requirement
Provision a journal_id (128-bit or stronger random immutable UUID) when the source journal is created and persist it in a separately protected journal registry/sidecar, signed deployment manifest, or owner-controlled configuration. Do not derive it from a mutable path, PID, branch, journal_head or genesis zero hash. If no stable journal_id is available, ingestion must HOLD rather than merge streams.
Bind consumer identity to (consumer_namespace, journal_id). Preserve a source-owner identity and key ID separately. Do not treat SHA-256 chain integrity as source authentication.

## Exact projection cursor model
Persist source_journal_id, accepted_sequence, accepted_chain_hash, observed_journal_head, consumer schema version and last_ack receipt. Use one DB transaction per page (or smaller atomically committed record batch) to MERGE immutable receipts and update cursor only after all rows in the transaction verify.
Page preconditions: schema exact; read_only=true; task_binding_required=true; production_admission=false; hardware_execution_authenticated=false; after_sequence equals stored accepted_sequence; anchor_hash equals stored accepted_chain_hash; first_sequence equals accepted_sequence+1; records are contiguous; every previous_hash equals prior chain hash; final record hash equals batch_head; next_sequence equals final sequence (or unchanged for empty page). For a zero-record page, require batch_head==anchor_hash and do not move accepted_sequence.
Per-record uniqueness: (consumer_namespace, journal_id, sequence) and (consumer_namespace, journal_id, receipt_id). Duplicate identical digest is idempotent; same identity with differing receipt/capsule/chain digest is an integrity conflict and quarantines this stream.
Within the same transaction that stores projection records, update accepted_sequence and accepted_chain_hash to next_sequence and batch_head. ACK only after commit and exact read-back. If ACK is lost, replaying the same page returns the same ACK. A failed transaction must not advance cursor.
Cross-page continuity: the next page anchor_hash must equal the previously accepted chain hash. journal_head may change as new records append; track it as an observation, not as a cursor. complete=true only means caught up to that export snapshot. Polling the current source again may reveal appended records.
Out-of-order or overlapping pages are rejected or held for reconciliation; never skip a gap. If a duplicate page starts before accepted_sequence, verify stored sequence/digest identities exactly; do not reset the cursor.

## Data placement and boundedness
Store capsule bytes in a bounded immutable Strata CAS/archive addressed by capsule_sha256. SensorGraph graph properties hold references and compact metadata only: journal_id, sequence, receipt_id, capsule digest, chain hash, plan_id, session_id, generation, provenance digest and source binding references. Do not put base64 capsules or raw outputs into graph-node properties.
Bound each page by capsule bytes and node/edge budget. The producer's max 4 MiB capsule page is not automatically compatible with the AssistX observation route's 32 KiB per-request limit. A dedicated transport must support bounded streaming/chunking or single-record capsule size limits and verify the full capsule digest after reassembly.
Keep client-observed execution telemetry on its existing separate schema and endpoint.

## Edge cases to test
1. Correct first page: after=0, anchor=zero, records 1..N, batch_head=record N chain hash.
2. Next page: after=N, anchor=prior accepted chain hash, records N+1..M.
3. Source grows between pages: journal_head changes but anchor continuity still holds.
4. Empty page: zero rows, next_sequence unchanged, batch_head equals anchor; ACK without cursor movement.
5. Lost ACK after commit: identical retry returns identical receipt.
6. Gap, wrong anchor or reordered page: no graph write and no cursor movement.
7. Same sequence with alternate capsule/hash: conflict and stream quarantine.
8. Same capsule digest under separate journal IDs: shared CAS bytes allowed, separate provenance and issuer authority retained.
9. Consumer restart after commit-before-ACK: exact cursor read-back, no duplicate event.
10. Oversized individual capsule or page: reject/hold or use verified bounded chunk transfer; never truncate.
11. Export snapshot grows: complete=true from earlier page is not permanent source completion.
12. Source journal lacks stable journal_id: hold pending explicit identity provision.

## Worktree and resource guard
Magnitude checkout: /tmp/magnitude-lineage-recovery.ewIESJ, branch recovery/strata-checkpoint-placement-20261219, HEAD 9b6e6ba10e9ada81ad72d5ccf8c3c02d910ca576. Preserve existing untracked scratch.
AssistX checkout: /home/scott/worktrees/assistx-strata-unified-phase132, branch integration/strata-unified-phase132, HEAD 12f8334de49c21a960498b2d25d6e22176364fe0. Preserve pre-existing untracked tests/strata_transactional_live_probe.py.
Latest observation: MemAvailable 32,063,136 kB; SwapFree 12,696 kB; I/O full avg300 3.25%. No builds or tests until resource admission recovers. Existing SensorGraph processes remained alive; no live MCP tool surface was exposed for a query.