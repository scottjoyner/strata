# Phase 89F.16H — Admission vs reconciliation after revocation
Status: protocol refinement discovered during review of the 15/15 in-memory replay model. Design only; no implementation or live DB operation.

## Problem
The current replay reference model checks the active session epoch and current policy epoch before looking up an existing receipt. This means a receipt that committed successfully but whose ACK was lost could become unreconcilable if the session is revoked or policy epoch advances before the retry. That conflates authorization to create new state with authorization to read back a previously committed historical outcome.

## Split two operations
NEW_ADMISSION: requires current active issuer/key policy, current session epoch, current namespace/audience authorization, freshness, valid signature, valid query/result envelope, source sequence policy and all source-specific checks. It may append a new receipt and advance the stream head.
RECONCILE_EXISTING: read-only lookup for a previously committed immutable receipt. The caller must prove possession of the exact original signed envelope (signature verified against the historical key/policy epoch retained for that receipt) or present a strongly authenticated receipt lookup credential. The service compares stream identity, sequence, envelope digest, result digest and stored commit receipt. It may return the original ACK but MUST NOT create or advance state.

Do not let a revoked key authorize new admissions. Do not let revocation erase valid historical acceptance evidence. A compromised-key incident may mark historical receipts as disputed/tainted under an explicit owner policy, but must preserve their original acceptance record and provenance.

## Correct processing order
1. Parse envelope under strict size/schema/canonical rules; compute envelope digest.
2. Resolve stream identity and (stream, sequence) index.
3. If a stored receipt exists, verify the request matches the stored envelope digest exactly and authenticate historical provenance using the original key ID/epoch record. Return its recorded ACK read-only. If same stream/sequence but digest differs, reject fork; do not reinterpret this as a retry.
4. If no stored receipt exists, proceed through current NEW_ADMISSION policy: active issuer key, current session epoch, current audience/scope, freshness, sequence continuity, transaction uniqueness, source-version monotonicity and source consistency gates.
5. Persist immutable receipt, accepted stream head and commit receipt in one transaction. ACK only after commit and exact read-back.
6. If commit status is ambiguous, use RECONCILE_EXISTING. Never create a second event identity or advance sequence to escape ambiguity.

## Historical trust retention
Persist the exact issuer ID, key ID, key epoch, signed body digest, envelope digest, policy revision ID, signature verification time, acceptance time, session ID/epoch, and acceptance verdict with each accepted receipt. Retain public verification material and signed key-rotation/revocation statements so historical signatures can be verified later. Private keys are never retained in the evidence DB.
Record revocation effective time and scope. Current-policy revocation blocks NEW_ADMISSION. Historical reconciliation depends on whether the receipt was accepted before the effective revocation and whether a later compromise policy explicitly invalidates it. Do not silently overwrite the old verdict.

## Sequence semantics must be source-defined
Contiguous `source_sequence = previous + 1` is safe only if the issuer guarantees one gapless stream for the exact stream key. If the issuer sequence is global across multiple namespaces/sources or events can be legitimately omitted, gaps are normal and should be proven with signed predecessor links/checkpoints rather than guessed away. Define whether source sequence scope is per issuer, per database session, per namespace, per source ID or per query identity. The current V2 envelope contains source_sequence but no previous-receipt hash; sequence monotonicity alone cannot prove a gap-free chain.
Recommended source stream identity should include issuer/key lineage, namespace, source ID, query identity or query-registry ID, and session ID/epoch. Decide whether sequence is global or scoped per stream and encode that contract in the schema before deployment.

## Reference-model correction required
The in-memory reference model is a useful state-transition oracle but currently checks active session/policy before duplicate lookup. It intentionally rejects old-epoch retry; this is not the desired final behavior. Extend it with separate reconcile_existing() and admit_new() APIs. Add tests: commit then revoke session then reconcile exact old signed envelope; commit then rotate key then reconcile under historical key record; exact duplicate after expiry; new receipt under revoked key rejected; same sequence different envelope remains fork; historical receipt tainted by explicit compromise policy remains preserved but cannot be used for new derivations.

## Additional database requirements
- Immutable accepted_receipt table with unique stream+sequence and transaction ID.
- Current stream head row with revision/CAS lock.
- Historical key/policy/session registry with append-only rotation/revocation records.
- Separate dispute/taint overlay; never delete or mutate original receipt.
- Independent monotonic checkpoint outside rollbackable acceptance DB.
- Read-only reconciliation path must not extend session leases or reactivate revoked sessions.

## Execution/qualification plan
Update the pure reference model first; then add durable adapter in isolated staging. Test lost ACK + revocation, lost ACK + key rotation, expiry, compromise taint, concurrent exact retries, competing fork, and backup rollback. Run process-kill tests across pre-commit, commit, read-back and ACK boundaries. No live SensorGraph DB until staging passes and an owner-approved trust policy is pinned.

## Current constraints
Last read-only sample: MemAvailable 31,551,864 kB; SwapFree 896 kB; I/O full avg300 8.19%. Heavy build/test remains HOLD. SensorGraph processes 12201/12203 remained alive. No project checkout modified.