# Evidence-bound procedural memory — Phase 88 research handoff

Status: reproduced local research; native Magnitude/Strata integration and deployment remain unqualified. The experimental SDK is not the production ABI. Do not treat historical evidence as current authorization.

## Reproduction evidence

Phase 88 audited 24 original phase archives, 879 entries and 853 manifest-listed file hashes. Two nested manifests lacked individual coverage by their enclosing manifests. These checks establish local integrity, not external authenticity.

A fresh isolated build of Phase 80 passed 24/24 SDK lifecycle checks, 84/84 independent result decisions and 512/512 concurrent immutable session replays, with one winner among eight activation contenders. The 200-query warm historical retrieval median was 12.539 microseconds versus 12.509 microseconds originally. Independent audio replay matched 160/160 scalar results and 32/32 graph bindings.

| Artifact | SHA-256 |
| --- | --- |
| phase88_research_replication_package.zip | 5e8b9ff16ca8aec861ec2c0d51a63ba871a853350d0286d1c6515ae997a543f9 |
| phase80_unified_native_sdk.zip | dd08005f23ce33e10456acfeeef01d660bc4dd3bbf7f438782ff120c5d6afb3a |
| Phase 88 INTEGRATION.md | bd61e7d2ae57abf39b5cd5f1cfdbcdb8d42650b280926821f6e3d08dce6a8b6d |
| Phase 88 sdk_execution.log | 60129fa86c4ccbbcb0f99fa2a4f924cb55e6d7d18b1fbb98f88ca3d1f4bfd636 |

These digests identify the separately retained artifacts; this documentation commit does not contain the archives themselves.

## Results and limits

Separate local experiments measured 86.48% amortized historical authentication savings, 66.67% fewer source hash operations, 42.14% faster captured-byte revalidation, 43.75% lower procedural consumer cost and 44.18% lower deterministic audio processing cost. Different denominators and verification modes prevent adding these percentages. No actual LLM token avoidance has been measured.

Adaptive proof-selection policies in Phases 74, 74B, 75, 75B and 75C incurred respective overheads of 8.49%, 31.79%, 76.95%, 70.24% and 198.34% against their best fixed strategies. All remain economically unqualified. The Phase 84 lazy admission improvement against eager reuse was 2.65%, with a mixed-workload regression. Retain negative evidence.

## Phase 89 integration specification

Goal: link a typed, read-only capability adapter to an isolated Magnitude/Strata target, preserve provenance and separate historical from captured-current eligibility. Phase 80 exposes mn::SDK, mn::Session, mn::Mode and mn::Receipt. Phase 85's trust gate is a wrapper, and Phase 86–87 graph prototypes are not yet native dependencies. Both archived fixture libraries were revoked at the final Phase 85 policy revision; use them for archive-only tests. Live execution tests require separately enrolled and independently qualified fixtures.

Proposed request and outcome contract:

- request_id: unique caller identifier; repeated receipt digests are not independent evidence.
- capability_id and version: pinned operation descriptor and schema.
- captured_input_digest: exact canonical input identity with declared modality normalization.
- context_digest: algorithm, source, runtime and relevant dependency identities.
- mode: HISTORICAL or CAPTURED_CURRENT, never inferred from one another.
- library_pin and generation: immutable authenticated snapshot and controller CAS generation.
- trust_revision and session_epoch: authorization state and session lifetime identity.
- outcome: REUSED, FRESH, HOLD or FAILED with explicit reason.
- output_digest and evidence_refs: result commitment, qualification and provenance.
- cost_receipt: elapsed time, operation counts, initialization, validation and probe costs with explicit units.

Do not duplicate signature verification in the adapter. Graph candidates cannot authorize themselves. Reject malformed requests, unknown capabilities, context mismatch or missing policy state without partial output. No automatic model escalation, arbitrary action execution, trust enrollment or active pointer mutation from a request.

| Gate | Required check |
| --- | --- |
| A0 | Verify archive manifests, rebuild reference SDK, runtime pin matches, 24/24 lifecycle and 84/84 reference checks. |
| A1 | Separately linked typed adapter, exact qualified outputs, unknown/malformed requests withheld. |
| A2 | All 16 source-change masks; implementation/runtime drift withholds all affected results. |
| A3 | Archived revoked fixtures remain archive-only; separate execution fixture and trust state. |
| A4 | Session pinning, activation, rollback, expiry, restart and stale-generation denial. |
| A5 | Append isolated graph outcomes with source/output binding and observation deduplication. |
| A6 | Preregister fixed, eager, lazy and recomputation comparators; matched randomized cohorts, complete cost accounting, uncertainty intervals. No promotion on regression or inconclusive results. |
| A7 | Independent checks and explicit deployment approval for production changes. |

Provisional A6 target: at least 5% median charged improvement over a prospectively selected strongest fixed comparator, no material cohort regression and paired uncertainty supporting improvement. This is a proposed threshold, not a demonstrated result.

## Delivery sequence

1. Rebuild the reference and pin compiler/runtime identities.
2. Link an isolated read-only adapter and compare outputs before introducing graph writes.
3. Integrate trust and outcome schema; distinguish source drift, revoked trust, missing evidence and economic defer.
4. Exercise the acceptance matrix and publish source, tests, logs, manifest and explicit PASS/HOLD decision on a research branch.
5. Separate production integration and deployment qualification from research branch publication.

No production service, model weights, original evidence, or live trace ingestion changes are authorized by this document. Actual LLM inference avoidance (Phase 83B) remains HOLD. Cross-host execution, atomic source capture, cryptographic rollback protection, external trust anchoring and semantic learned-representation equivalence remain outstanding.

Research manuscript: *Evidence-bound procedural memory for reusable computational capabilities* (unpublished draft).
