# Phase 89K delivery

- Status: synthetic signing qualification PASS (10 runs, 190 assertions); actual Phase 89J snapshot detached signature PASS; production trust enrollment NOT DONE; promotion HOLD.
- Algorithm: Ed25519 with domain-separated canonical JSON.
- Actual source repository: https://github.com/scottjoyner/knowledge
- Actual source ref: refs/heads/research/strata-factory-89f19-20261221
- Signer/verifier implementation is published separately in scottjoyner/strata.
- Test-only key ID: 91a5086df23145f8c225684fb7e9b45a4acbfec301cf522413ccb85909614ef7.
- Actual signed Knowledge source commit: 7613a26c7dd79db455de0b6b5135091d179ef14f.
- Actual Knowledge source tree: a4d5ec029552c52bcf9b8ab8ff574025a4e6e283.
- Actual signed file scope: 111 records / 1,578,464 bytes; every file, submodule and LFS record was compared with the Phase 89J recursive snapshot.
- Synthetic recursive fixture: three nested submodule commits and one LFS OID.
- Private signing key: generated ephemerally and NOT persisted.
- Signed envelope and public test key: retained; public key is not enrolled as a production trust anchor.
- Archive: phase89k_signed_snapshot_manifest.zip; SHA-256 0e8f96fa031af154a767e5d92b03446a35882d0b4aa182e1955f8c5a136592b5.
- Handoff tar: phase89k-handoff.tar.gz; SHA-256 efc5c603b7bc81d7cd2ce1263310c05a259f0a8dbe455d91ebe28eb3d3c5d32e.
- ZIP integrity, SHA256SUMS and HANDOFF_SHA256SUMS: PASS.

The minimum-epoch floor is enforced when supplied by the trust policy. The package includes the 111-file Phase 89J parent snapshot and recursive verifier for offline manifest-object checking. A secure monotonic policy store, out-of-band production key enrollment, distributed revocation and cross-host verification are not implemented. The test key must never be added to production trust.