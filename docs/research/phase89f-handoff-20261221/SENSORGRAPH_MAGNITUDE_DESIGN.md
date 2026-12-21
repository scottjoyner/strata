# SensorGraph × Magnitude × Strata — integration design
Status: design proposal from read-only source inspection. No live SensorGraph DB mutation or integration code change.

## Clear system responsibilities
SensorGraph coordination MCP: SQLite archive/coordination DBs selected by operator env SG_ARCHIVE_DB and SG_COORD_DB. Read-only source exposes bounded indexed reads over graph_nodes, graph_edges, graph_sessions, agents and observations. Exact live DB paths and DB health remain unconfirmed. Existing Hermes-managed processes must be reused; do not restart them.
Magnitude: deterministic computational execution. Inspected active checkout exposes typed Plan / PlanId / CompiledPlan, PlanCache, Dispatcher, scalar/fused/dual-checked backends, verification modes, DispatchReceipt (input/output SHA-256) and incremental/scheduled sessions.
Strata: proof-gated content-addressed outputs, protected witness admission, durable receipts and checkpoints. Keep payload bytes and cryptographic authority here.
FleetGraph-RS: separate Rust/redb property graph prototype at /home/scott/git/fleetgraph-rs. Do not conflate it with SensorGraph SQLite or live Neo4j.

## Proposed SensorGraph provenance schema
Node types: SourcePin, SourceSnapshot, Plan, PinnedBinding, DispatchAttempt, DispatchReceipt, ProofReceipt, CASArtifact, WitnessCheckpoint, Issuer, QuarantineDecision, ActivationDecision.
Typed edges: pins_to, binds, dispatches, produced, verified_by, stored_as, acknowledged_by, activates, supersedes, invalidates, quarantines, derived_from.
Every projected event carries schema_version, deterministic event_id, source identity + revision/watermark, plan_id, binding_digest, result_digest, issuer/signature reference, proof/verifier identity, backend, verification mode, timing scope and witness revision. No secrets or large result payloads in graph properties.

## Authority and consistency rules
Magnitude is authoritative for plan validation, source binding and dispatch receipts. Strata CAS/witness is authoritative for payload bytes, proof, issuer authorization, activation and durable operation receipts. SensorGraph is a queryable provenance projection, never the sole authority for correctness or payload.
Avoid direct dual writes. Commit signed execution/result receipts to Strata first, then publish a deterministic outbox event. Project with idempotent graph transaction keyed by event_id + source revision. Persist projection receipt/watermark and reconcile exact event IDs, node identities, edge endpoints and digests. Lost ACK must be safe to replay. Projection failure creates a retryable gap; it cannot erase or invalidate a committed computation.
Source changes invalidate only dependent bindings/results. Preserve old history and add revisioned invalidation edges. Quarantine is issuer/authority scoped: revoking one issuer's binding must not revoke another issuer's independently authorized reference to deduplicated bytes.
## Lifecycle and economics
Model hot (resident), warm (verified CAS, cheap reactivation) and cold (archive restore/reconstruction) as policy states, not alternate sources of truth. Measure compute, proof, witness prepare/commit, mirror, ACK, warm GET, cold GET, signature verification, graph projection, storage/transfer, reactivation and invalidation independently.
Admission value must include bounded-horizon recurrence less acquisition, verification, activation, storage, projection, eviction and displaced-knowledge reacquisition costs. Detect regime change separately from item recurrence: transient changes decay; sustained changes use a two-stage fast-adaptation path. Compare static, current dynamic, switching-cost guard and shift detector on held-out traces; no universal threshold claim.
## Staged implementation
A. Resume existing SensorGraph MCP; verify DB identity/status/watermark read-only; inspect Magnitude worktree state. No restarts.
B. Freeze versioned event contract and field authority; deterministic SourcePin and binding digest.
C. Shadow-only projection to isolated staging from Magnitude DispatchReceipt + Strata proof/activation receipts.
D. Qualify duplicate replay, lost ACK, out-of-order events, partial projection, restart, source invalidation, issuer quarantine and independent reconstruction.
E. Benchmark full protected lifecycle with matched inputs and >=30 paired rounds per size only after resource admission is healthy. Retain raw timings, signatures, receipts and hashes; report distributions.
F. Integrate Rust API and Magnitude SDK; SensorGraft consumes verified provenance. Production rollout needs separate change approval and rollback plan.

## Holds
SensorGraph source marks archive surface Phase A; do not enable until guard PASS + owner sign-off. SG_* paths were not exposed to this inspection. Compact Strata checkpoint bounds representation only, not total history. No hostile-root/dual-store rollback defense established. Local SQLite CAS timings are not protected-witness timings. Last swap observation was 44 KiB free; no compute until safe.