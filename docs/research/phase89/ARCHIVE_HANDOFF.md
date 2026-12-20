# Archive handoff and integrity pins

The Git branch preserves the native reference SDK compilation sources, original qualification harness and verifier, typed archive-only adapter, fresh replay results and package reproduction script. The ZIP files themselves are retained separately; the Git checkout is not a self-contained fixture distribution. Do not treat the archived fixture keys as live trust.

| Archive | SHA-256 |
| --- | --- |
| phase88_research_replication_package.zip | 5e8b9ff16ca8aec861ec2c0d51a63ba871a853350d0286d1c6515ae997a543f9 |
| phase80_unified_native_sdk.zip | dd08005f23ce33e10456acfeeef01d660bc4dd3bbf7f438782ff120c5d6afb3a |
| phase89a_archive_adapter_replay.zip | 758741bde14a99f09be31709cbf87a581e6ae1ea7eabc23c9d5d5ded36d09a21 |

Verify the separately supplied Phase 89A ZIP digest, extract it, and run bash reproduce.sh in phase89_delivery with the pinned interpreter and development dependencies. That package includes the untouched Phase 80 ZIP, 13 manifest-listed files, raw diagnostic outputs, replay logs, adapter and independent verifier. The Phase 88 aggregate archive includes historical metadata and graph databases; it has not been cleared for public binary publication.

The isolated build is qualified only for the archived fixtures. Native live Magnitude/Strata integration, newly enrolled execution capability, authoritative trust/epoch checks, graph writes and economic qualification remain HOLD. No production deployments.
