# Phase 89E — isolated native snapshot mechanism probe

Mechanism PASS; native integration and economic promotion HOLD. Baseline: 53d3a8c8e110bb2e889023b187fd32e6705992e1, docs/research/phase89d/gate.cpp. Original core.hpp and reproduce.sh unavailable at attempted paths. The probe was compiled and executed locally, not on the fleet. Fleet observation: MemAvailable 49360344 kB, SwapFree 1960 kB, SwapTotal 8388604 kB. No remote compile, inference or deployment.

36 randomized matched cohorts, 64 requests per arm; synthetic 256 KiB Ed25519-signed payload, 16 KiB context, in-memory SQLite. Eager reauthenticates each query; snapshot authenticates at admission. Both retain transactional policy/revocation checks, context hash, cap and duplicate rejection. External commits conservatively invalidate the snapshot through connection-local PRAGMA data_version; this is not protection from out-of-band disk corruption or arbitrary same-connection mutations. Integration must encapsulate mutations and define host/storage integrity assumptions.

Observed aggregate ms: eager complete 2471.058, snapshot 551.943 (77.66% reduction); query-only 2016.501 vs 77.885 (96.14% reduction); recovery bucket including admission 1940.737 vs 33.349. Authentication calls 2340 vs 36. Context 24.677 vs 24.958; policy 44.458 vs 36.749; journal 38.238 vs 15.944. Buckets are instrumented and not additive wall totals. Signing/key generation excluded. Complete timing includes independently reconstructed receipt with same hash primitive, admission, revocation and teardown.

2304/2304 paired receipt comparisons, 4608/4608 reconstructed receipt checks (same SHA-256 implementation), 10/10 negative controls rejected: duplicate, drift, revision, revoked, generation, epoch, cap, invalid signature, external mutation, corrupt re-admission. Failed request rollback checked.

Frozen local archive SHA-256: 9892f7659458df095b9af5ab20c3937be32197165f8aad048b6d263c904e6dde
Local C++ source SHA-256: 74e5c44c8e7f18c93071d39d8dce41daf43bb592f1b4cb62d726cee9f3f7b05a

Archive/source remain separately packaged; this commit records findings only. No Phase 89D fixture replay, original fresh-compute comparison, historical pin qualification, live Magnitude/SensorGraft integration, cross-host qualification or production authorization. Next: recover frozen core and fixture, instrument recover/results, preserve source/runtime drift checks and original receipt semantics, test local and external mutation invalidation and race boundaries, rerun original preregistered economic criteria.
