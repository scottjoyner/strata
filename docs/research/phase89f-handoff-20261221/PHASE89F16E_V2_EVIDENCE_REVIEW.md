# Phase 89F.16E — Review of SensorGraph graph-query evidence v2 consumer
Status: static code review of a new local Magnitude commit. Tests not run; no live database access; no production changes. Commit under review is local research work, not independently qualified.

## Newly discovered local work
Magnitude worktree HEAD advanced from 9b6e6ba to 90d4a6b on branch recovery/strata-checkpoint-placement-20261219.
Commit: 90d4a6b0e4a28ed0555176f759e47827f4604659 — `WIP: draft SensorGraph evidence v2 Magnitude consumer`.
Changes: inference/strata-knowledge/src/sensorgraph.rs + ring dependency in crate/workspace/lock. The existing V1 source-reported envelope is retained. New code adds SensorGraphEvidenceEnvelopeV2, BodyV2, IssuerPolicyV2, VerifiedSensorGraphEvidenceV2.
Do not overwrite, reset, amend or clean this worktree. It already contains extensive untracked experiment artifacts.

## Strong design improvements in v2
- Ed25519 detached signature over domain-separated canonical JSON body.
- Caller-pinned public issuer policy: issuer/key ID, key epoch, active status, role, namespace scope and audience.
- Strict envelope size limit, deny_unknown_fields, canonical wire byte check, lowercase fixed-length SHA-256 fields, output schema/units validation.
- Bounded time validity: observed no more than 30 seconds in future, age at most 300 seconds, expiry after now, max lifetime 600 seconds.
- Result bytes must match signed SHA-256, be canonical JSON, have exact rows structure/count and match declared field types.
- The API deliberately labels snapshot_consistency_verified=false and query_replay_verified=false. It does not turn a valid signature into a false claim of database snapshot proof.

## Trust boundary preserved
SensorGraphEvidenceV2Verdict marks envelope integrity, signature, issuer policy and freshness verified, but leaves snapshot consistency and query replay false. This is correct. `parse_and_verify` does not construct a SourcePin; the trusted caller must still bind only after source consistency and replay are independently established.
The V1 type still uses `source-reported-unverified`. Do not silently promote V1 fixture trust or treat V2 signature verification as proof that the source database returned truthful rows.

## Required follow-up before qualification
1. Persist and enforce monotonic `source_sequence` per (issuer_id, key_id, namespace, source_id, session_id/session_epoch). The source code comment says it does not compare sequence against prior accepted receipts. Add explicit replay/fork protection backed by durable state; reject equal/reversed sequence unless exact idempotent receipt is already stored.
2. Bind `session_epoch` and `session_id_hash` to a separately provisioned authenticated session registry. A signed stale/old session must not become fresh by caller clock alone.
3. Verify `transaction_id` uniqueness and map it to a durable source-side transaction/outcome, not just non-empty string.
4. Confirm `snapshot_id` calculation includes all source-defining fields and does not let omitted source sequence/transaction fields collide across logically distinct snapshots. It is not a database snapshot proof; still add a pinned read transaction / snapshot token or independent replay.
5. Explicitly validate issuer_policy fields: issuer_id/key_id/key_epoch/role and unique nonempty bounded namespace/audience sets. Require minimum audience and namespace constraints to be provisioned via trusted control plane. Audit policy update/revocation race.
6. Add key epoch rollover tests, overlapping keys, compromised-key revocation after receipt acceptance, and historical verification policy. The source currently supports one supplied policy per call; caller owns safe rotation.
7. Add bounded output-schema rules for unique field names, allowed type strings, nullable semantics, units, numeric range, row count and deterministic canonical row ordering. Avoid accepting NaN/Infinity or integer-vs-float ambiguities in JSON.
8. Canonical JSON via serde_json::to_value/to_vec and byte equality should be checked for duplicate-key rejection, escaped Unicode, negative zero, integers beyond i64/u64, float exponent spellings, deeply nested values and canonicalization compatibility with the SensorGraph producer.
9. `verify_result_bytes` hashes bytes and validates JSON canonical form/schema, but does not execute the query. Keep query replay flag false until a separately versioned query replayer verifies against an identified immutable database snapshot.
10. Add explicit issuer-scope revocation propagation to Strata knowledge permissions without automatically revoking independently authorized CAS duplicates.
11. Tests must cover malformed signatures, wrong key, wrong epoch, disabled issuer, role, namespace, audience, stale/expired/future time, body digest mismatch, snapshot digest mismatch, result digest mismatch, schema mismatch, row count, canonical JSON, size ceilings and sequence replay/fork.

## Important limitation
The current v2 draft verifies a signed statement and declared result bytes. It does not create a trusted SourcePin and it does not solve live SensorGraph transaction snapshot consistency, source sequence durability, or authenticated journal identity. These remain distinct from STRJNL02 source-journal identity design.

## Current operational state
Read-only probe: MemAvailable ~30.5 GiB; SwapFree 52 KiB; I/O full avg300 ~8.15%. Existing SensorGraph MCP processes 12201/12203 remained present. No tests, build, live DB query, database write, key provisioning or production change were performed. AssistX checkout stayed at 12f8334de49c21a960498b2d25d6e22176364fe0 with pre-existing untracked test file preserved.

## Next action
Wait for safe compute admission, inspect remaining v2 tests and test helper code, add the durable source-sequence/replay state design, then run the smallest crate-local test target in a bounded isolated target directory. Do not run the full inference workspace build. Only make SourcePin conversion possible after independent snapshot consistency and query replay evidence is present.