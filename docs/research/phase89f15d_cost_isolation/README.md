# Phase 89F.15D companion — Signed SQLite reuse cost isolation

Research only; not an extension of the protected witness. Parent documentation verified at bfce7849b7f1e1e9125ef0a80c21dd9d51ee6570 (Phase 89F.15C). The companion isolates graph computation, proof checking, signing, synchronous SQLite insertion, and authenticated local retrieval before adding the separate-process witness overhead. This benchmark does not implement active allocation, witness IPC, quarantine, checkpoint anchoring or a recovery protocol. The table is keyed by graph/source identity, not a deduplicating payload CAS implementation. No production changes.

Executed locally in disposable temporary SQLite databases: 3 deterministic constructed directed graph sizes, 7 source rounds each, 12 fresh and 12 retrieval measurements per round, 21 acquisition measurements. Positive integer edge weights; proof checks relaxation and a tight incoming edge for every non-source. The comparison oracle is a repeated SciPy Dijkstra computation, not an independent solver. 525/525 byte comparisons passed; 21/21 deliberate payload tamper controls rejected by signature verification. Fresh and reuse ordering alternates; acquisition always precedes reuse. Graph creation, identity generation, key creation, DB creation and output comparisons are outside the timed region. Warm local retrieval includes SQL, SHA-256 and Ed25519 verification, not re-running the proof.

| Vertices | Median acquisition ms | Median fresh ms | Median warm reuse ms | Estimated additional hits to break even |
|---:|---:|---:|---:|---:|
|8192|8.161875|2.7307575|0.2415995|3|
|16384|10.938423|6.53542|0.3615795|1|
|32768|20.971457|12.672217|0.535977|1|

Break-even estimate ceil(max(0, acquisition - fresh)/(fresh - reuse)), using pooled medians, assumes no other costs and equality suffices. Per-round estimates span 2–3, 1–2 and 1–2 respectively. Each of 21 rounds had lower acquisition-plus-12-reuses cost than the sum of 12 measured fresh operations plus one estimated fresh operation (within-round median). This is an estimated 13-request fresh baseline, not 13 measured fresh requests. No confidence intervals or independent host replication.

Per-round measured data (nanoseconds; median values rounded to nearest integer):
```csv
vertices,round,acquisition,median_fresh,median_reuse,sum_12_fresh,sum_12_reuse,estimated_extra_hits
8192,0,8161875,2569144,215604,33875370,2962978,3
8192,1,9052685,3058278,236936,36547806,3815298,3
8192,2,5872205,2914454,286378,37999705,3547114,2
8192,3,8349750,2601042,240891,32068781,3120035,3
8192,4,6674104,3414631,294352,46103449,4462858,2
8192,5,8253703,2453462,251384,32987497,4250325,3
8192,6,7278689,2611208,240651,34374974,3497814,2
16384,0,13476407,5915041,356404,79006552,5525742,2
16384,1,9640340,5194900,296602,67119305,5991638,1
16384,2,10559569,6308275,354534,79220096,6319652,1
16384,3,10938423,6412206,316486,79142367,5185210,1
16384,4,10581213,8073192,391744,99605100,7788144,1
16384,5,17640094,6985030,410738,85624404,6416834,2
16384,6,17869510,9119600,331532,181748873,5117843,1
32768,0,18376052,13431703,469304,176646711,8467467,1
32768,1,16085108,13847144,644844,180518082,8238326,1
32768,2,31108113,13481134,597629,164401844,7457624,2
32768,3,17689235,11700019,624678,150576737,8267302,1
32768,4,25145577,12563464,612462,153915499,7760360,2
32768,5,20971457,11464623,515116,142758827,6229132,1
32768,6,23480450,12536205,472658,149541240,6401731,1
```

Reproduce: OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python bench.py > results.json. Linux x86_64; Python 3.13.5, NumPy 2.3.5, SciPy 1.17.0, SQLite 3.46.1, cryptography 46.0.4. Exact executed source SHA-256 fbef33b6c47af9bb0276d74edf59d37036393b010b1b516c0ce58c054422f0ff; Git blob fa9d9494829c6a0d02c0478054b5d71f5021d119. Local raw results SHA-256 f4b86b3cfbdbf23636c400500d416a08955e74d0a949d2ede4f26baa94f3c3bb (raw JSON delivered separately, not committed here). Fleet Commander read-only health attempt timed out; no remote compute or production edits. No separate knowledge-repository update. Next use actual Phase 89F.15C protocol and measure prepare/mirror/ACK/get, restart/cold reads, quarantine checks and reactivation costs separately; do not promote based on this isolation experiment.
