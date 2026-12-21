# Phase 89J — Recursive Git submodules and Git LFS snapshots

**Synthetic qualification: PASS. Actual selected-tree snapshot: PASS. Production promotion: HOLD.**

## Implemented
The provider extends Phase 89I's immutable Git-tree snapshot model to recursively walk pinned submodule commits and materialize Git LFS payloads from the local Git LFS object cache.

For every Gitlink it requires a matching .gitmodules path and URL, an initialized child checkout, a clean child worktree, exact child HEAD equal to the pinned gitlink commit, and the configured origin equal to the declared URL. It recursively snapshots nested submodules, records commit and tree IDs, validates the nested manifest, and rejects cycles/depth overflow.

For every LFS pointer it parses the exact v1 pointer schema, enforces a maximum payload size before reading, locates the object in that repository's local .git/lfs/objects store, verifies declared size and SHA-256 OID, and stores the payload as a content-addressed object. Missing or corrupt objects are rejected; this provider does not download anything.

## Synthetic qualification
Ten runs, ten assertions per run: **100/100 PASS**.
- Parent with two submodules; one child contains another submodule (three pinned submodule commits total).
- LFS payload inside a nested submodule successfully materialized and verified.
- Nested manifest, gitlink commit/tree, and submodule origin verified.
- Dirty submodule rejected.
- Incorrect submodule origin rejected.
- Missing LFS object rejected.
- Corrupt LFS object rejected.
- Oversized LFS payload rejected before reading.
- Independent snapshot verification passed.
- Root manifest record omission rejected.
- Nested submodule manifest tampering rejected.

## Actual research-tree snapshot
Source worktree: /home/scott/worktrees/strata-factory-89f19-20261221 (remote scottjoyner/knowledge, branch research/strata-factory-89f19-20261221).
Commit: 7613a26c7dd79db455de0b6b5135091d179ef14f.
Root tree: a4d5ec029552c52bcf9b8ab8ff574025a4e6e283.
Selected paths: 50-Research/computational-verification/strata-factory, 20-Projects/sensorgraft-trace, 50-Research/magnitude-sdk.
111 files; 1,578,464 bytes; no submodules or LFS within the selected paths. Snapshot readback and Git blob verification passed.

The full repository has two LFS-tracked SQLite evidence files outside the selected paths. Their local LFS objects are absent. An explicit capture attempt with a raised file-size bound returned lfs-object-missing for each. No database payload was read or substituted with its pointer.

## Trust and limits
This is a reproducible snapshot of committed Git content and recursively pinned gitlink commits, plus locally cached LFS payloads. It is not a complete build dependency lock. Relative submodule URLs are not normalized; unresolved or mismatched URLs are rejected. Submodules must be initialized locally. LFS transfer server identity, authentication, and fetching are outside scope. No production authorization, cross-host qualification, or live Magnitude/SensorGraft execution.

## Decision
Keep research-only. It is now possible to represent nested submodule and LFS object identity without silently accepting pointer text as the payload. Do not claim the actual selected Magnitude/SensorGraft research tree itself contained submodules or LFS; it did not.