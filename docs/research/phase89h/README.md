# Phase 89H — Concurrent pathname-replacement stress

**Result: fail-closed stress qualification PASS; atomic snapshot qualification remains HOLD.**

## Experiment
On the NAS SMB2 mount, a concurrent writer performed 40 atomic pathname replacements during each of 20 source-capture attempts. It alternated two complete 64 KiB payloads. The reader used Phase 89G capture and verified every accepted object by SHA-256 before classifying it.

## Result
- Replacement attempts: 800.
- Capture attempts: 20.
- Accepted complete snapshots: 0.
- Rejected capture races: 20.
- Torn or mixed snapshots among accepted results: 0 (there were no accepted results).
- No production source, configuration or model was touched.

All 20 capture attempts failed closed under this sustained replacement schedule. The outcome is not a positive atomicity proof: because every attempt was rejected, the test demonstrates withholding under contention, not successful snapshot semantics during a write race.

## Interpretation
This is a fail-closed behavior check for path replacement, not a multi-file atomic snapshot and not a general hostile-writer proof. A lower-contention case can still produce a valid per-file content-addressed copy, as Phase 89G showed. A true consistent view across a source set still requires a server-side snapshot, immutable version tree, lease, or filesystem snapshot primitive.

SMB2 on this NAS does not support the FICLONE ioctl, and symlink creation is unsupported. No production authorization, live Magnitude/SensorGraft integration, cross-host qualification, or inference savings were established.

## Reproduction
Run `python3 stress_race.py` in an environment with the Phase 89G `capture.py` beside it and write permission to an isolated scratch directory.
