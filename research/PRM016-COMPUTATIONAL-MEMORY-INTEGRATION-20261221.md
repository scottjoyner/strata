# PRM-016 integration pointer — Strata / Magnitude

Date: 2026-12-21

This note binds the PRM-016 native computational-memory research into the existing Strata/Magnitude continuation without declaring a model integration complete.

## Current references

- Knowledge research branch: `scottjoyner/knowledge` / `research/prm-016-computational-memory-handoff-20261221`
- Knowledge handoff commit currently recorded: `723286c3b5c6a5b8ddcd758c5404e73503f848b6`
- NAS binary workspace archive: `/nas/backups/PRM-016-computational-memory-handoff-20261221/prm-016-research-workspace-20261221.tar.gz`
- NAS archive SHA-256: `d23bed191df23b17da44db79c0f0720d370c2acace72e317a90298a35158212f`
- SensorGraph session DB: `/nas/backups/strata-magnitude-sensorgraft-session-20261221/sensorgraft/strata-magnitude-session.sgj`
- SensorGraph namespace/revision: `SessionContinuity` / 25
- PRM Workstream ID: `ws-prm016-computational-memory-20261221`
- Next action ID: `task-prm016-magnitude-binding-20261221`

## Integration responsibilities

1. Strata remains the bounded orchestration and resource-admission layer.
2. Magnitude remains the computational evidence engine: typed plan, SessionId, SourcePins, generation, incremental invalidation and ReceiptJournal.
3. SensorGraph remains the canonical project/session/evidence graph.
4. The current PRM operators are reference experiments. Do not promote them into the existing production path without Rust ABI, reference parity, sanitizer, real-GGUF and consumer qualification.

## Immediate gate

Recover the true Magnitude source repository and active ReceiptJournal/session from its canonical runtime, since the inspected local source worktrees have no usable Git common-dir and no active journal was located. Verify the exact SessionId, generation and SourcePins. Only then append SensorGraph checkpoint generation 2. A source SHA-256 alone is not a verified repository commit or producer identity.

## Next experiments

- Real GGUF block loading (read-only); tensor metadata and quantization scale validation.
- Dense/CSR/INT4/INT8 unified operator ABI and Rust port with scalar fallback / guarded AVX2.
- Persistent authenticated decoded-weight sessions with anti-rollback and revocation.
- Actual prefill/decode and model-layer parity benchmarks, including conversion, scale and authentication costs.
- A real Strata consumer receipt and independent second-host reproduction.

At the last host observation x1-370 swap had only about 100 KiB free and I/O PSI remained elevated. Do not use this checkpoint as a resource admission token. Recheck before compilation or inference.

Production promotion remains HOLD. No reasoning-skill claim follows from synthetic matrix-kernel results.
