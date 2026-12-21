# Phase 89F.16C — Canonical projection identity and payload digest v1
Status: deterministic encoding proposal plus independently computed golden vector. Not implemented in Rust/Python and not yet execution-qualified.

## Goals
Separate stable event identity from the immutable event payload. Retries of the same journal sequence must retain the same event ID; a changed payload at that same key must be detected as a conflict, not silently treated as a new event.

## Primitive encoding
All multi-byte integers are unsigned little-endian. UUID bytes use the RFC 4122 16-byte network-order representation. Strings are UTF-8 without normalization, prefixed by u32 little-endian byte length. Fixed SHA-256 digests are exactly 32 raw bytes. Reject invalid UTF-8, overlong values, invalid hex, overflow, duplicate source records where schema disallows them, and unknown schema versions. Never hash display-formatted hex when raw digest bytes are defined.

## Event identity
event_id = SHA256(domain || lp(consumer_namespace) || journal_uuid_16 || u64le(sequence))
domain is exact ASCII bytes `magnitude.sensorgraph.projection-event.v1` followed by one NUL byte. journal_uuid_16 is the immutable externally provisioned source journal identity; it is NOT present in journal-export.v2 and must be assigned by the source owner. `consumer_namespace` isolates independent projections. Sequence is the one-based journal frame sequence. The unique storage key remains (consumer_namespace, journal_uuid, sequence); event_id is its deterministic digest.

## Payload fingerprint
payload_sha256 = SHA256(domain || fields) with exact order:
1. ASCII schema string as lp(schema).
2. sequence u64le.
3. receipt_id, previous_hash, chain_hash, plan_id: 32 raw bytes each, in that order.
4. session_id: presence byte 0 or 1, then 32 bytes when present.
5. identity_provenance_sha256: presence byte, then 32 bytes when present.
6. generation: presence byte, then u64le when present.
7. instruction_count and output_count: u64le each.
8. source_count: u32le; then each source in exported array order: source_id u32le, version u64le, query_identity_sha256 32 bytes, snapshot_id_sha256 32 bytes, evidence_receipt_sha256 32 bytes.
9. capsule_sha256: 32 raw bytes.
The capsule bytes are separately stored in immutable CAS and must hash to capsule_sha256 before projection. Do not include capsule_base64 in the payload fingerprint; its decoded bytes are checked against the digest. Preserve source array order exactly; it represents the binding inventory/order emitted by the journal. Do not sort it after export.
Presence bytes must be exactly 0 or 1. Absent optional fields contribute no value bytes. Reject extra/unknown fields for this schema version. Domain is exact ASCII `magnitude.sensorgraph.projection-payload.v1` followed by NUL.

## Golden identity vector
Inputs:
- consumer_namespace = `strata-projection`
- journal UUID = `12345678-1234-5678-9abc-def012345678`
- sequence = 42
Expected identity preimage hex:
`6d61676e69747564652e73656e736f7267726170682e70726f6a656374696f6e2d6576656e742e763100110000007374726174612d70726f6a656374696f6e12345678123456789abcdef0123456782a00000000000000`
Expected event_id:
`89293e3754b2de70b1050da2c81f6085daeb78d972c8615b6547f5edbaa7a71d`

## Golden payload vector
Illustrative record fields: schema `magnitude.strata.journal-export.v2`; sequence 42; receipt_id=`11` repeated 32 bytes; previous_hash=`22` repeated 32; chain_hash=`33` repeated 32; plan_id=`44` repeated 32; session_id=`55` repeated 32; identity provenance=`66` repeated 32; generation 7; instruction_count 2048; output_count 8; one source (ID 101, version 41, query=`77` repeated 32, snapshot=`88` repeated 32, evidence=`99` repeated 32); capsule digest=`aa` repeated 32.
Expected payload preimage length: 453 bytes.
Expected payload_sha256: `809ad764bbb49d14bbacf2b532d2c9f0cd4ec00ca5c073498dcb8043fa50dd1c`.
These are encoding test vectors only. The repeated-byte digests are placeholders, not valid signatures or a real journal export.

## Projection transaction contract
Within one graph transaction: assert exact immutable source journal identity and schema; check unique consumer/journal/sequence and receipt identities; create immutable receipt/provenance references; store payload fingerprint and capsule CAS reference; update accepted sequence and accepted chain hash only when the page is contiguous and valid; commit; then read back and ACK. Same key/same payload fingerprint is idempotent. Same key/different fingerprint is a conflict and quarantines the stream pending investigation. A committed graph transaction with lost ACK is recovered by reading the exact projection receipt/cursor.

## Implementation cautions
- No stable journal UUID currently appears in journal-export.v2; source registry/manifest is a prerequisite.
- next_sequence is last included sequence, not next requested sequence.
- anchor_hash must equal the previously accepted chain hash.
- journal_head can legitimately change between page exports as source journal grows.
- page transaction + cursor advance must be atomic.
- Separate integrity from authenticity: SHA-256 is integrity, not source identity/authentication.
- Dedicated capsule ingestion route, not AssistX's client-observed telemetry endpoint.
- Keep task binding, production admission, hardware attestation and engineering acceptance as independent gates.

## Next implementation step
Implement shared Rust/Python encoders only in isolated disposable staging; check both languages against the two vectors above, then property-test length boundaries, invalid hex, absent optional fields, source array order, conflicting payload and schema rejection. Do not add this to a live SensorGraph DB or run builds while the fleet resource gate is closed.