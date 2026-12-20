# Phase 89 integration specification — candidate, not authorized deployment

**Goal:** integrate a small, typed, read-only computational capability adapter into an isolated Magnitude/Strata test target. Preserve SensorGraft provenance and explicit historical/current eligibility. Do not modify production repositories, active services or original evidence. The Phase 80 static library is the native reference; Phase 85 trust wrapper and Phase 86–87 graph are not yet native dependencies. Both Phase 85 fixture libraries are revoked at the archived final policy revision: use them for archival tests only. A new execution-qualified fixture requires explicit research enrollment and independently verified evidence, not resetting the archived revocation ledger.

## Proposed interface and invariants

| Field | Meaning |
|---|---|
| request_id | Caller-generated unique identifier; duplicate IDs are not independent evidence |
| capability_id / version | Pinned operation descriptor and schema version |
| captured_input_digest | Exact canonical input identity; modality-specific normalization is declared |
| context_digest | Algorithm, source, runtime and applicable dependency identities |
| mode | HISTORICAL or CAPTURED_CURRENT; never infer one from the other |
| library_pin / generation | Immutable authenticated snapshot; generation changes only by controller CAS |
| trust_revision / session_epoch | Current local authorization state and lifetime identity |
| outcome | REUSED, FRESH, HOLD, or FAILED; explicit reason required |
| output_digest / evidence_refs | Exact result commitment, qualification and provenance |
| cost_receipt | Measured elapsed time, operation count, initialization, validation, and probe costs; units explicit |

The proposed interface is not the current SDK ABI. P80 exposes `mn::SDK`, `mn::Session`, `mn::Mode`, and `mn::Receipt` (see `archives/phase80_unified_native_sdk.zip`). Maintain its historical receipt semantics. Prefer a narrow adapter rather than a parallel implementation of signature verification. No new trust enrollment, active pointer mutation, production writes, arbitrary code execution or automatic model escalation from a request. The graph may suggest candidates, but only the native admission boundary and an explicitly approved trust gate may permit execution. Reject malformed data, unknown capabilities, context mismatch and unavailable policy state without partial output. Do not report a missing result as successful. Retain historical evidence separately from eligibility; use a fresh locally controlled fixture for execution tests.

## Work breakdown and acceptance matrix

| Gate | Executable check | Candidate pass requirement |
|---|---|---|
| A0 artifact integrity | Verify exact archive manifests and rebuild the P80 SDK in a new scratch tree | All enclosing hashes pass; runtime pin matches; 24/24 native and 84/84 reference checks |
| A1 typed interface | Link one isolated adapter against the native library; run typed positive and negative tests | Exact outputs for every qualified operation; unknown or malformed requests HOLD |
| A2 source invalidation | Compare all 16 source-change masks; include implementation/runtime drift | All source-local decisions match reference; global context drift withholds all |
| A3 trust separation | Use separate fixture trust state and archived revoked libraries | Revoked archive retrieval explicitly historical only; no live eligibility restored |
| A4 session lifecycle | Open, activate, rollback, expire, restart, and attempt stale generation | Existing immutable historical sessions stay pinned; stale live eligibility denied |
| A5 graph provenance | Append separate research graph outcomes, compare source/output bindings and deduplicate observations | No original evidence changed; graph records cannot authorize themselves |
| A6 economic qualification | Preregister fixed, eager, lazy and recompute comparators; repeat randomized matched cohorts | Exact equivalence; include all startup/teardown/capture/probe costs; report intervals; no promotion on regression or inconclusive result |
| A7 authorized integration | Separate approval for live repository, host, resource budget and deployment scope | Until approval and independent checks, HOLD |

Provisional A6 target for discussion: at least 5% median charged improvement over the strongest prospectively selected fixed baseline on a preregistered workload, no material per-cohort regression and a paired uncertainty interval supporting improvement. This threshold is proposed, not established by Phase 88. Use independent repeats and a predeclared sample-size rationale. Track completed, capped, failed and held separately. Phase 83B remains HOLD; no inference/token savings may be claimed without actual approved model completions and token receipts.

## Handoff order

1. Build a clean Phase 80 reference and capture compiler/runtime identities; retain the Phase 88 fresh replay as the initial comparison.
2. Link a minimal read-only adapter into a separately named test target; compare exact outputs against both qualified implementations before adding graph writes.
3. Integrate a local trust policy boundary and graph event schema; do not conflate source drift, runtime drift, revoked trust, missing evidence or economic defer.
4. Exercise the complete acceptance matrix against isolated data. Produce source patch, tests, replay logs, manifest and an explicit PASS/HOLD decision. Only then request approval for a real repository integration or remote workload.

## Non-goals

No inference service changes, no live trace ingestion, no arbitrary agent action execution, no production deployment, no claim of general semantic equivalence, no cryptographic rollback-protection claim. Cross-host and power-loss tests, full runtime dependency capture, external trust anchoring, semantic learned representations, and actual LLM utilization remain future qualification work.
