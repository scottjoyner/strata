# Phase 89I — Immutable Git-tree snapshot provider

**Result: local provider qualification PASS; selected real research-tree snapshot PASS; production promotion HOLD.**

## Key finding
The NAS share is SMB2 and lacks FICLONE/reflink. The fleet source workspace is ext4, but FICLONE is also unsupported there. We therefore qualified an alternative source of multi-file consistency: an immutable Git commit/tree object.

A Git tree is a content-addressed, immutable set of pinned blobs. The provider snapshots a named commit and explicit subpaths, verifies each archived file against its Git blob object ID, and records both commit and root tree IDs. It never reads a working file to form the snapshot. A dirty checkout is rejected before capture and again at finalization, so the result is not mislabeled as current workspace state.

## Implementation
- Require clean worktree and pin HEAD commit plus root tree.
- Reject unpinned submodules and unsupported Git tree entry modes.
- Use git archive on one immutable commit and explicitly selected subtrees.
- Verify each file's bytes against the exact Git blob object ID (SHA-1 or SHA-256 repository object format).
- Preserve symlink targets as inert text blobs; never follow or create symlinks in the snapshot.
- Store content-addressed objects, publish a manifest atomically, and verify every object on read.
- Recheck checkout cleanliness and HEAD/tree identity before publishing.
## Synthetic qualification
Ten runs, nine assertions each: **90/90 passed**.
- Immutable commit/tree view and independent readback.
- Worktree edits after capture do not mutate pinned snapshot objects.
- Dirty checkout rejected.
- Advancing to a new commit produces a new snapshot identity.
- Concurrent worktree mutation during archive causes current-eligibility rejection.
- Unpinned submodule rejected.
- Stored-object tampering rejected.
- Symlink represented as inert target text without following it.

## Actual selected research snapshot
Source worktree: `/home/scott/worktrees/strata-factory-89f19-20261221`.
- Commit: `7613a26c7dd79db455de0b6b5135091d179ef14f`.
- Root tree: `a4d5ec029552c52bcf9b8ab8ff574025a4e6e283`.
- Worktree clean before and after snapshot.
- Selected paths: `50-Research/magnitude-sdk`, `50-Research/computational-verification/strata-factory`, `20-Projects/sensorgraft-trace`.
- 111 tracked entries, 1,578,464 bytes.
- Git blob and snapshot object verification: PASS.

This is a pinned research/knowledge subtree, not the complete Magnitude implementation checkout. The `magnitude-sdk` directory itself contains only a small descriptor; the larger computational-verification and SensorGraft research folders contain the substantial selected content.
## Scope and limitations
The multi-file atomic view is the selected content of one immutable Git tree object, not a snapshot of uncommitted working-directory bytes. This is exactly the desired behavior for committed source revisions. Dirty tracked or untracked worktrees are rejected rather than silently omitted.

Submodules are rejected pending recursive submodule commit pinning and validation. Git LFS pointer entries are currently treated as ordinary Git blobs; actual LFS payloads are not resolved, so any required LFS content needs a separate pinned provider. Git archive attributes that omit or transform files are caught by membership/blob mismatch and cause rejection.

The actual snapshot covers the selected paths only. It does not qualify all repository contents, runtime dependencies, generated files, external tools, or live SensorGraft/Magnitude execution. No production code was modified, no deployment occurred, and no inference economics were measured.

## Decision
Use immutable Git-tree snapshots for committed source revisions where the repository and selected subtrees are fully pinned. Keep the Phase 89G content-copy path only as an observational capture mechanism for uncommitted sources, never as proof of an atomic multi-file view. Production authorization remains disabled.

## Reproduction
Run `python3 qualify.py` in this directory. To re-verify the actual snapshot, import `verify` from `git_snapshot.py` and pass the exact source worktree and `actual-strata-snapshot` directory. The saved manifest records the commit, tree, selected paths, per-file SHA-256 and Git blob IDs.