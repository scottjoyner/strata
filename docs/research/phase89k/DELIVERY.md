# Phase 89K delivery

- Status: synthetic signing qualification PASS (10 runs, 190 assertions); actual Phase 89J snapshot detached signature PASS; production trust enrollment NOT DONE; promotion HOLD.
- Algorithm: Ed25519 with domain-separated canonical JSON.
- Actual source repository: https://github.com/scottjoyner/knowledge
- Actual source ref: refs/heads/research/strata-factory-89f19-20261221
- Actual signed source commit: 7613a26c7dd79db455de0b6b5135091d179ef14f
- Actual source tree: a4d5ec029552c52bcf9b8ab8ff574025a4e6e283
- Actual signed file scope: 111 records / 1,578,464 bytes; every file and source identity matches the verified recursive snapshot.
- Synthetic recursive fixture: three nested submodule commits and one LFS OID.
- Private signing key: generated ephemerally and NOT persisted.
- Test-only public key ID: 456d7d6548818f5702d5176587dfed2cb78b454c6749e26b018baa90d39bf30f.
- Provider implementation is in https://github.com/scottjoyner/strata, branch research/phase88-procedural-memory.
- Archive: phase89k_signed_snapshot_manifest.zip; 208200 bytes; SHA-256 b26da29838ec67c6e31857135eb29eccbaf2949f9db4b8bde35dbb524eb8155b.
- ZIP integrity and internal SHA256SUMS: PASS.

The minimum-epoch floor is enforced when supplied by the trust policy. A secure monotonic policy store, out-of-band production key enrollment, distributed revocation and cross-host verification are not implemented. The test key must never be added to production trust.