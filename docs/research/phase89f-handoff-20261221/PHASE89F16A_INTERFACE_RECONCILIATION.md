# Phase 89F.16A — interface reconciliation: journal export vs observation publisher
Status: source-level interface audit complete; adapter design proposed; no code/test execution, no live graph query, no production writes.

## Why this reconciliation matters
The prior handoff recommended extending the existing AssistX ingestion path. Static inspection found two related but distinct contracts. They must not be treated as wire-compatible.

## Contract A — Magnitude/Strata durable journal export
Location: /tmp/magnitude-lineage-recovery.ewIESJ/inference/strata-knowledge/src/journal.rs
Schema: magnitude.strata.journal-export.v2
Record content: sequence, receipt_id, previous_hash, chain_hash, plan_id, optional session_id, provenance fingerprint, generation, instruction/output counts, source versions, capsule SHA-256 and base64 capsule.
Batch content: after_sequence, first_sequence, next_sequence, complete, anchor_hash, batch_head, journal_head, records, read_only=true, task_binding_required=true, production_admission=false, hardware_execution_authenticated=false.
Publisher-side semantics: journal export re-reads and verifies on-disk frames/capsule digests/hash chain and independently replays the capsule before returning it. Export is a bounded read-only page; export alone is not a transport signature or production authorization.

## Contract B — AssistX client-observed execution publisher
Location: /home/scott/worktrees/assistx-strata-unified-phase132/src/assistx/magnitude_observations.py
Endpoint documented at docs/magnitude-publisher.md: POST /api/fleet/magnitude-execution-observations/{receipt_id}.
Input schema: strata.magnitude-client-receipt.v2. Exact flat shape includes task_id, attempt_id, node_label, model, provider response/request/stream digests, finish reason, duration, token counts, provenance=client_observed_stream and explicit false flags for content export, production admission, hardware authentication and engineering acceptance.
Authentication uses a separate dedicated MAGNITUDE_ASSISTX_PUBLISHER_TOKEN (>=32 ASCII chars), constant-time compare, and no operator-token fallback. The publisher disables redirects/proxies, verifies TLS, validates exact ACK, and leaves outbox items pending on failure.
Importer requires two unique constraints, deduplicates provider receipt, verifies immutable read-back, returns exact receipt_id/payload_sha256 acknowledgement only after transaction commit. Identical replay is accepted; conflicting payload returns conflict; missing constraints/graph unavailable fail closed.

## Compatibility finding
Contract A is a replay-verifiable computational capsule/journal page. Contract B is an observation of a client-visible model response with token accounting. They differ in schema, semantics, payload, authority and identifiers. The Contract B endpoint MUST NOT be sent Contract A payloads, and Contract A must not be flattened into fake client-observed fields. Contract B's false authority flags do not establish a Strata proof or Magnitude mathematical correctness receipt.
Historical Phase 104C/104D documentation reports another cross-boundary fixture/AssistX path, but the currently inspected phase132 endpoint is not demonstrated to consume magnitude.strata.journal-export.v2. Revalidate the precise earlier collector endpoint and commits before claiming compatibility.

## Recommended narrow bridge
1. Keep Contract A as the authoritative Strata journal export. Verify schema, canonical encoding, page anchor, every frame hash, capsule digest and native replay on the receiving side.
2. Add a separate authenticated journal-capsule ingestion endpoint or adapt a verified existing endpoint with a new explicit route/schema version. Do not overload /magnitude-execution-observations.
3. Persist source_journal_id, sequence, receipt_id, previous_hash, chain_hash, capsule_sha256, session_id, plan_id, generation, provenance digest and source revision tuple as historical capsule metadata. Store capsule bytes in a bounded private archive/CAS; graph nodes hold content references only.
4. Enforce unique (consumer_namespace, source_journal_id, sequence) and receipt_id. Same key+same digest => idempotent ACK; same key+different digest => hard conflict. Never merge on a key and silently accept mismatched immutable fields.
5. Commit graph projection and consumer cursor in the same database transaction. Advance only the contiguous verified sequence; out-of-order pages remain pending. On lost ACK, query the stored receipt/cursor before retry. On restart, reconcile the graph projection against the authoritative source journal export.
6. Keep client-observed response telemetry (Contract B) in its existing separate historical observation model. It may link to a computational receipt only through an explicit, validated relation, never by equating IDs.

## Identity and trust layers
Integrity: SHA-256 digests, journal frame chain and canonical capsule hashes.
Authenticity: exporter identity, signed/HMAC transport envelope and trusted key identity. SHA-256 by itself is not authentication.
Semantic correctness: independently replayed capsule and verifier result.
Source truth: SensorGraph source snapshot/query evidence verified against the live source contract; current adapter labels fixture evidence source-reported-unverified.
Authority: task binding, production admission, hardware attestation and engineering acceptance remain distinct gates. Journal export currently explicitly denies production admission and hardware execution authentication.

## Worktree custody
Magnitude: /tmp/magnitude-lineage-recovery.ewIESJ, branch recovery/strata-checkpoint-placement-20261219, HEAD 9b6e6ba10e9ada81ad72d5ccf8c3c02d910ca576. Extensive pre-existing untracked scratch: preserve.
AssistX inspected checkout: /home/scott/worktrees/assistx-strata-unified-phase132, branch integration/strata-unified-phase132, HEAD 12f8334de49c21a960498b2d25d6e22176364fe0. Pre-existing untracked tests/strata_transactional_live_probe.py: preserve.
FleetGraph-RS remains a separate project; SensorGraph SQLite MCP remains a distinct running service.

## Next tests when resource admission is healthy
- Schema confusion: Contract A payload sent to Contract B must be rejected before graph transaction.
- Contract A exact capsule replay and page-chain validation with independent verifier.
- Duplicate event same digest, conflicting receipt/digest, duplicate sequence, lost ACK, partial page, out-of-order gap and restart cursor reconciliation.
- Tamper capsule bytes, page anchor, prior hash, chain hash and source revision; each rejected with no cursor advance.
- Verify capsule archive permission/size bounds and graph stores references, not large payloads.
- Keep Contract B's existing receipt idempotency/conflict tests unchanged; add a separate test module for journal ingestion.
- Explicitly assert no Task/AgentRun/TraceEvent or production admission/acceptance claim is created by either historical ingest path.

## Resource hold
Last check during this audit: MemAvailable 32,531,208 kB; SwapFree 0 bytes; SwapTotal 8,388,604 kB. No builds, tests, benchmarks or live DB operations are permitted until swap/I/O admission recovers. No live SensorGraph MCP query was available in this session; processes 12201/12203 were only observed running.