# Strata computational knowledge research — full handoff
Date: 2026-12-21
Repository: scottjoyner/strata
Branch: research/phase88-procedural-memory
Base branch head inspected before handoff: 8e6727fca8d63bf355389750a7435ecd98281843
Scope: research documentation and replication custody only. No production deployment or production data mutation.

## Executive state
The work has advanced from switching-cost-aware computational knowledge replacement (89F.14H) through protected live CAS recovery and contention (89F.15 / 15B), compact checkpoint recovery (89F.15C), and isolated signed local acquisition/retrieval economics (89F.15D companion). Numerical results are encouraging but do not demonstrate universal economic superiority or production readiness.

Priority is to measure the complete protected lifecycle using the actual 89F.15C witness: request validation, proof admission, witness commit, receiver mirror, ACK, authenticated GET, restart/cold retrieval, quarantine checks and reactivation. Do not promote the isolated local SQLite results as protected witness performance.

## Phase 89F.14H — switching-cost-aware replacement
Reported executed qualification: two constructed workload scenarios; 2,240/2,240 output comparisons; 66/66 explicit security/persistence controls; 24/24 signed activation records; 8/8 independent oracle verifications; 18/18 retained blob instances; historical quota checks PASS; original evidence preserved.
Short shift: fresh 3,087.09 ms; static 2,187.20 ms; dynamic 2,318.01 ms; switching-cost guarded 2,118.53 ms. Guarded and static made the same decisions; timing difference is not an algorithmic improvement.
Sustained shift: fresh 4,665.56 ms; static 3,600.02 ms; dynamic 2,926.08 ms; guarded 3,491.86 ms. Dynamic remained materially faster than guarded on sustained change.
Guarded short shift avoided four replacements and two reacquisitions versus dynamic; archived payload fell from 912 KiB to 496 KiB (45.61%). One completed run per scenario; constructed workloads only; universal superiority NOT DEMONSTRATED.
Source: https://github.com/scottjoyner/strata/blob/709de6d026c629893645201ee557bea043806654/docs/research/phase89f14h/patch.py
Findings: https://github.com/scottjoyner/strata/blob/fe0fa2d35124c7220d5fc247ab9beb33e48f5c6a/docs/research/phase89f14h/README.md

## Phase 89F.15 — protected live CAS metadata recovery
Two completed qualification runs; 265 counted checks each; read-only independent audits PASS. Separate unprivileged receiver (UID 65532) and witness (UID 65530); immutable content-addressed outputs; atomic witness metadata/blob update; signed prepare/mirror/ACK; crash-clone recovery. Same-host trusted verifier; no hostile-root or dual-store rollback protection. No active allocation/economic policy integration.
https://github.com/scottjoyner/strata/blob/be2c8f845e6b9de3cf80d142c103c3d9f8e7f8b3/docs/research/phase89f15/README.md

## Phase 89F.15B — protected CAS contention
Seven controlled cases passed with exact final metadata parity versus sequential execution of the trusted policy. Duplicate admission, issuer quarantine ordering and delayed ACK cases covered. Not a general linearizability claim; limited contention matrix; no compaction or protected economics integration.
https://github.com/scottjoyner/strata/blob/be2c8f845e6b9de3cf80d142c103c3d9f8e7f8b3/docs/research/phase89f15b/README.md

## Phase 89F.15C — compact protected checkpoint
Two runs, 406 checks each; independent archive audits reconstructed 42 operations, 41 entry bindings, 83 signature bindings, 40 blob hashes and 42 historical quota states per run. Six disposable-copy tamper controls rejected. Checkpoint cap 512 bytes; observed peak 207 bytes; legacy metadata at revision 42 was 52,089 bytes and crossed its 32,768-byte limit at revision 27. This is checkpoint representation reduction, NOT total database/storage reduction: historical operation, ACK and archive tables still grow. Not protected against hostile witness/database root or coordinated dual-store rollback.
Sources:
- https://github.com/scottjoyner/strata/blob/bfce7849b7f1e1e9125ef0a80c21dd9d51ee6570/docs/research/phase89f15c/checkpoint.py
- https://github.com/scottjoyner/strata/blob/bfce7849b7f1e1e9125ef0a80c21dd9d51ee6570/docs/research/phase89f15c/qualify_checkpoint.py
- https://github.com/scottjoyner/strata/blob/bfce7849b7f1e1e9125ef0a80c21dd9d51ee6570/docs/research/phase89f15c/audit_checkpoint.py
- https://github.com/scottjoyner/strata/blob/bfce7849b7f1e1e9125ef0a80c21dd9d51ee6570/docs/research/phase89f15c/tamper.py
- https://github.com/scottjoyner/strata/blob/bfce7849b7f1e1e9125ef0a80c21dd9d51ee6570/docs/research/phase89f15c/README.md

## Phase 89F.15D companion — isolated signed local CAS cost
Executed locally on constructed sparse directed graphs. Seven rounds per size; 12 fresh and 12 authenticated retrieval timings per round; one acquisition each round. 525/525 byte comparisons; 21/21 deliberate payload tamper attempts rejected by Ed25519 verification. Medians:
| Vertices | Acquisition ms | Fresh ms | Signed SQLite retrieval ms | Reuse speedup | Median additional hits to break even |
|---:|---:|---:|---:|---:|---:|
| 8,192 | 8.161875 | 2.7307575 | 0.2415995 | 11.30x | 3 |
| 16,384 | 10.938423 | 6.535420 | 0.3615795 | 18.07x | 1 |
| 32,768 | 20.971457 | 12.672217 | 0.5359775 | 23.64x | 1 |
This was local SQLite, not Phase 89F.15C protected witness IPC. Acquisition included computation, proof check, Ed25519 signature and synchronous SQLite insert. Warm retrieval included SQL, SHA-256 and signature verification; it did not rerun the mathematical proof. Graph generation, key/DB setup and comparisons were outside timed regions. Seven rounds per size are preliminary, not an independent replication or robust distributional claim.
The break-even estimate is ceil(max(0, acquisition - fresh)/(fresh - reuse)); it assumes no extra costs. Do not combine this with 89F.14H times as if they came from one experiment.
Benchmark: https://github.com/scottjoyner/strata/blob/b6ed2a35ddfa7fdc9bcd83ffda8acf9eb82e2801/docs/research/phase89f15d_cost_isolation/bench.py
Findings: https://github.com/scottjoyner/strata/blob/05d1a6795912c4260346975488cbfec608ce09ff/docs/research/phase89f15d_cost_isolation/README.md
Executed source SHA-256: fbef33b6c47af9bb0276d74edf59d37036393b010b1b516c0ce58c054422f0ff
Raw results.json SHA-256: f4b86b3cfbdbf23636c400500d416a08955e74d0a949d2ede4f26baa94f3c3bb (11,372 bytes; this conversation's sandbox artifact is the source copy; not mounted on x1-370 during this handoff).

## Reproduction
From a disposable Linux scratch directory, verify source SHA-256, then:
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python bench.py > results.json
Required stack in the recorded run: Python 3.13.5, NumPy 2.3.5, SciPy 1.17.0, SQLite 3.46.1, cryptography 46.0.4. Do not overwrite preserved experiment evidence. Use a fresh output directory per run and retain host/software metadata.

## Fleet and operational custody
Fleet Commander configuration identifies x1-370 and NAS paths /nas and /home/scott as accessible. Read-only health probe at handoff: MemAvailable 42,230,544 kB; SwapFree 236 kB. The swap headroom is critically low. No new computation was launched; prior local benchmark artifacts were not found mounted at /mnt/data on x1-370. Remote compute and production modification were not used in this handoff.
NAS destinations prepared for this handoff: /nas/research-data/strata-phase89f-handoff-20261221/ and knowledge mirror pointer /nas/shared-knowledge-mirror/50-Research/llm-research/Strata-Computational-Knowledge-Handoff-20261221.md. Originals are not to be modified.

## Critical limitations / explicit non-claims
- Constructed workloads, limited rounds; no universal economic superiority claim.
- 89F.15D does not exercise protected witness IPC, quarantine, checkpoint protocol, recovery, cold storage or active-set policy.
- 89F.15C's compact checkpoint does not make the entire witness archive bounded.
- No hostile-root or coordinated rollback defense has been demonstrated.
- No production deployment, migration, Magnitude integration, SensorGraft integration or separate live knowledge-repo update is claimed.
- Prior raw JSON hash is recorded; never recreate or relabel a summary as raw source evidence.

## Next-agent execution plan
1. Read this handoff and the linked 89F.14H, 89F.15, 15B, 15C and 15D artifacts before touching code.
2. Check current Git branch/head and working tree; preserve unrelated changes and verify NAS originals by hash.
3. Do not run experiments while swap remains critically low. Perform read-only diagnostics first.
4. In a fresh, isolated scratch directory, extend the Phase 89F.15C harness to time the complete protected lifecycle separately: prepare, witness validation/proof, durable commit, receiver mirror, ACK, GET, restart/cold GET, quarantine authorization check, and reactivation.
5. Compare matched arms: fresh compute; local authenticated CAS; protected witness warm retrieval; protected cold/restart retrieval. Same graph/source requests, alternating run order, at least 30 independent rounds per size after resource admission is safe.
6. Preserve exact per-operation raw timings, output hashes, proof receipts, signatures, checkpoint revisions, quota states, system metadata and SHA-256 manifest. Auditors must reconstruct outcomes independently.
7. Add adaptive hot/warm/cold admission only after measuring these costs; explicitly model activation, displacement, reactivation, verification, storage and evidence retention. Keep original evidence immutable.
8. Only then plan Rust-native API and Magnitude/SensorGraft integration. No production deployment without separate qualification and change approval.

## Handoff acceptance
A successor agent must report exact commit SHA, NAS paths, manifest results, test counts, resource observations, remaining holds and whether any writes occurred. If any source, raw result or NAS directory is missing, report the gap—do not infer it.
