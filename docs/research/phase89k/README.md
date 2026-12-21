# Phase 89K — Cryptographically anchored recursive snapshot manifests

**Research qualification: PASS. Production trust enrollment: NOT DONE. Promotion: HOLD.**

## Objective
Bind the recursive Git-tree snapshot from Phase 89J to a detached Ed25519 signature, so the root commit/tree, selected source scope, per-file identities, nested submodule pins, Git LFS payload identities, and a policy epoch are covered by one canonical signed manifest.

## Signed payload
The canonical manifest binds:
- Repository identity and source ref.
- Root Git commit and root tree object IDs.
- Sorted selected paths and source kind (committed Git tree).
- Policy epoch and explicit non-production authorization.
- Every file path, byte count, Git blob ID, SHA-256 content digest, object kind, and optional LFS OID.
- Every recursive submodule path, declared URL, exact commit/tree IDs and nested manifest digest.
- A sorted LFS OID index, which must match the LFS records.
- Total file count and byte count.

The canonical JSON is UTF-8/ASCII, sorted keys, compact separators. Ed25519 signs a domain-separated payload containing `magnitude-recursive-snapshot-manifest-v1` followed by a NUL separator and the canonical manifest bytes.
## Trust verification
The verifier requires a public key pinned in an external trust policy, checks the key ID against the actual public-key bytes, rejects revoked key IDs, checks the manifest digest and Ed25519 signature, then enforces a minimum policy epoch. Duplicate JSON keys are rejected by the strict parser.

The floor is external to the signed envelope. It must be stored in a durable, rollback-resistant policy authority (or an independently signed policy state with monotonic generation). Merely shipping a floor next to a manifest does not prevent an attacker from rolling back both. This phase tests floor enforcement when the trust policy is supplied; it does not implement a secure hardware or distributed monotonic counter.

## Qualification
Ten independent synthetic runs, 19 assertions each: **190/190 PASS**.
- Valid Ed25519 signature accepted.
- Root commit, nested submodule commit/tree, LFS identity, record removal and scope mutations rejected.
- Wrong pinned key and revoked key rejected.
- Stale policy epoch rejected.
- Signature, manifest digest, algorithm and envelope schema mutations rejected.
- Duplicate JSON keys, unsafe paths, unsorted records and records outside selected scope rejected.
- Manifest byte/file accounting must be exact.
## Actual Phase 89J snapshot
The actual selected research snapshot was independently re-verified against the pinned Knowledge repository worktree and then signed using a fresh, ephemeral research-only key.

- Repository: https://github.com/scottjoyner/knowledge
- Source ref: `refs/heads/research/strata-factory-89f19-20261221`
- Root commit: `7613a26c7dd79db455de0b6b5135091d179ef14f`
- Root tree: `a4d5ec029552c52bcf9b8ab8ff574025a4e6e283`
- Selected entries: 111 files / 1,578,464 bytes.
- Signed file records, submodule records and LFS index all exactly match the verified recursive snapshot.
- Detached envelope and corresponding public test key are retained. The private signing key was not persisted.

The signer/verifier implementation is published in scottjoyner/strata; the actual selected source snapshot is from scottjoyner/knowledge. The actual selected paths contain no submodules or Git LFS objects. Those cases are exercised by the synthetic signed manifest with three recursive submodule commits and one LFS payload.
## Security boundary and limitations
The key generated for this experiment is explicitly test-only. Its public key is stored alongside the envelope so independent verification can reproduce the experiment; this does **not** establish an independently trusted author identity. Production adoption requires out-of-band public-key enrollment, key rotation/revocation governance, durable anti-rollback policy state, and independent verification on another host.

This does not authenticate GitHub as a remote service, prove LFS transfer-server identity, or implement a production trust root. No production key was used; no production configuration, service, repository default branch, or model weights were changed. No live Magnitude/SensorGraft integration, cross-host qualification, inference savings or production authorization was established.

## Reproduction
Run `python3 qualify.py` to perform ten synthetic runs. Run `python3 verify_fixture.py` to verify the signed actual Phase 89J snapshot using only its retained test public key and the Phase 89J source snapshot. Requirements: Python 3 and the `cryptography` package. Do not copy the test key into production trust.