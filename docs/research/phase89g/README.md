# Phase 89G — Fail-closed content-addressed source capture

**Result: bounded local qualification PASS; atomic snapshot qualification NOT AVAILABLE; promotion HOLD.**

## Why this phase exists
Phase 89E/F improved runtime and context hashing. The next correctness risk is a source file or path changing while it is being captured. The connected NAS workspace is mounted over SMB2. An isolated probe found Linux FICLONE/reflink unsupported (EOPNOTSUPP). Symlink creation is also unsupported. SMB timestamps changed between repeated stat calls without byte changes, so mtime/ctime are deliberately not used as the sole change detector.

## Implemented reference
- Open source with O_NOFOLLOW and validate regular-file type and size bound.
- Copy bytes to a unique temporary file while computing SHA-256, in 64 KiB chunks.
- Compare stable device/inode/size identity before, after, and path-level checks.
- Re-open the current path and hash every byte again; reject if content or identity differs.
- Publish a content-addressed object using exclusive hard-link creation, fsync and readback hash.
- For a set, re-open and re-hash every source after all copies. If any earlier source changed, reject the group and do not publish the manifest.
- Publish the completed manifest through a temporary file and rename.
- Verify object size and SHA-256 on every read; the hash, not the filename or mode bit, is the integrity boundary.

## Actual qualification
Eight assertions passed:
1. Stable source produces a content-addressed snapshot.
2. Same-inode append during capture is rejected.
3. Path replacement during capture is rejected.
4. Oversized source is rejected.
5. Two-file content-addressed group and manifest verify.
6. Corrupted stored object is rejected on readback.
7. Earlier source replaced after later source capture is rejected by group fence.
8. Failed group publishes no manifest.

Symlink test: NOT QUALIFIED because the SMB mount rejects symlink creation (errno 95). FICLONE test: UNSUPPORTED on SMB2. These are limitations, not passing tests.

## Critical semantics
This is **not** an atomic multi-file snapshot. Each file is copied, then individually re-read and hashed. A group fence re-hashes every source after all copies, but it cannot prove that all source bytes coexisted at one instantaneous point in time on a remote SMB filesystem. Concurrent hostile-writer races beyond the tested replacement/mutation schedule remain unqualified. A versioned immutable source tree, server-side snapshot/lease, or filesystem with snapshot/reflink semantics is required for a true atomic source-set view.

The content-addressed objects are treated as immutable by convention; every read rechecks size and SHA-256. This does not protect against a privileged writer replacing both data and trusted manifest.

## Promotion
Keep Phase 89G local research-only. Do not use its manifest as a production-current-source authorization. Do not relax Phase 89E trust checks. Preserve 64 KiB streaming hash. No live Magnitude or SensorGraft integration, no cross-host qualification and no inference economics were tested.

## Reproduction
Run `python3 qualify.py` in this directory on the same NAS SMB mount. It creates only isolated temporary test directories under the Phase 88–89 handoff root. No original evidence or repository sources are modified.
