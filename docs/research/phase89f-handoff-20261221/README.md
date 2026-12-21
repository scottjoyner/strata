# Phase 89F research handoff

Start here: [SESSION_RESUME.md](SESSION_RESUME.md) preserves the exact next-session reconnect sequence for the existing SensorGraph MCP/SQLite service, Magnitude recovery checkout and resource hold.

[SensorGraph × Magnitude × Strata design](SENSORGRAPH_MAGNITUDE_DESIGN.md) documents system ownership, provenance graph vocabulary, outbox/replay contract, lifecycle economics, stage gates and open risks.

[Full research chronology](HANDOFF.md) covers 89F.14H through the 89F.15D companion, including test scope, numerical findings, limitations and reproduction instructions. [Next-agent prompt](NEXT_AGENT_PROMPT.md) provides the operational task handoff.

Important distinction: SensorGraph is the Hermes-managed SQLite archive/coordination MCP; FleetGraph-RS is a separate Rust/redb property-graph prototype. Do not conflate them. Reuse existing SensorGraph session; do not restart or replace its DB. Magnitude worktree has existing untracked scratch state; preserve it.

No claim of live SensorGraph DB query, integration, production deployment or universal economic superiority is made by this handoff. Latest observed x1-370 SwapFree was 44 KiB; no builds/benchmarks until resource gate recovers.

NAS copy: /nas/research-data/strata-phase89f-handoff-20261221/
Knowledge mirror pointer: /nas/shared-knowledge-mirror/50-Research/llm-research/Strata-Computational-Knowledge-Handoff-20261221.md


Phase 89F.16B: `PHASE89F16B_PAGE_CONTINUITY.md` documents exact page cursor semantics and projection ledger. Provision a stable source journal ID separately; validate anchor hashes, contiguous records and atomic cursor commits. `next_sequence` is the last included sequence.

Phase 89F.16C: see `PHASE89F16C_CANONICAL_IDENTITY.md` for proposed domain-separated event ID and payload digest encoding plus deterministic golden vectors. Stable journal UUID is an explicit prerequisite because journal-export.v2 does not contain a journal ID. Encoder implementation and Rust/Python parity tests remain pending.


Phase 89F.16C execution record: the standalone stdlib verifier `verify_phase89f16c_vectors.py` executed on x1-370 and returned `golden_vectors=2/2 PASS`. Event preimage length 87 bytes and payload preimage length 453 bytes; both SHA-256 outputs matched the published vectors. This is byte-encoding qualification only, not Rust/Python parity, source authenticity, or live database qualification. See `PHASE89F16C_EXECUTION.md`.


Phase 89F.16D: `PHASE89F16D_JOURNAL_IDENTITY.md` specifies STRJNL02 file-header identity, OS-CSPRNG journal UUID, separate owner-signed manifest, explicit STRJNL01 legacy enrollment without rewriting originals, and journal-export.v3. This is design-only, not implemented or qualified. Existing v1 format has no file-level journal ID; do not infer one from path or zero genesis hash.


Phase 89F.16E: review of local Magnitude HEAD 90d4a6b SensorGraph signed graph-query evidence v2 draft is now archived in `PHASE89F16E_V2_EVIDENCE_REVIEW.md`. Strengths: Ed25519 signatures, issuer/key epoch/role/scope/audience/freshness checks, canonical body/result hashing and strict size/schema checks. Crucially it keeps snapshot consistency and query replay unverified. Holds: durable source_sequence replay/fork protection, session epoch registry, transaction identity uniqueness, independent snapshot/query replay, key rotation/revocation and JSON canonicalization edge cases. No tests/builds/live DB operations; local WIP was not modified. Swap 88 KiB and I/O elevated.


Phase 89F.16F: `PHASE89F16F_REPLAY_STATE.md` specifies durable per-stream anti-replay state keyed by issuer/key epoch/namespace/source/session identity. Exact same-sequence+same digest is idempotent; same sequence+different digest is fork conflict; lower sequence is stale replay; transaction ID uniqueness, session epoch registry and independent rollback anchor are required. Atomic receipt+stream-head commit and ACK-after-readback. Design-only; no code/tests/live DB operations.


Phase 89F.16G: added `replay_state_reference.py`, executed with `replay_state_reference_checks=15/15 PASS`. It is explicitly an in-memory single-process reference model, not persistent/restart/concurrency/signature/live DB qualification. Covers duplicate ACK, fork conflict, sequence gap, precommit no-change, lost-ACK recovery, transaction reuse, version rollback/divergence, session epoch and policy epoch. Results: `PHASE89F16G_REPLAY_MODEL_EXECUTION.md`.


Phase 89F.16H: `PHASE89F16H_REVOCATION_RECONCILIATION.md` separates NEW_ADMISSION under current policy from read-only RECONCILE_EXISTING for a committed receipt whose ACK was lost before later key/session revocation. Historical verification material is retained; revocation blocks new admissions but does not erase previously accepted evidence. Source sequence scope/contiguity must be issuer-defined; v2 has no predecessor hash. The 16G model currently checks active session/policy before duplicate lookup and needs revision. Its 15/15 result is only an in-memory reference-model qualification.
