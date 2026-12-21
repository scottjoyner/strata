# Projection contract v0.1 — proposed, not qualified

Observed 2026-12-21: SensorGraph PIDs 12201/12203 remain alive; Magnitude HEAD 9b6e6ba10e9ada81ad72d5ccf8c3c02d910ca576 unchanged. SwapFree 8 KiB; IO full avg300 3.76. Compute HOLD.

## Identity and recovery
Use a domain-separated SHA-256 over length-framed canonical fields: schema version, issuer ID, source snapshot ID, source revision, plan ID, binding digest, authoritative operation receipt ID, event kind. Keep payload digest separately and reject an existing event ID with a different payload digest. Exclude delivery timestamps and retry counters from identity. Specify canonical encoding and golden vectors before implementation.

The authoritative journal must commit the receipt and outbox entry atomically, or derive the outbox deterministically from the committed receipt. A separately committed outbox without reconciliation is insufficient. Project each event and its receipt in one staging graph transaction. Advance the contiguous watermark only after exact receipt verification; retain gaps rather than skipping them. Lost acknowledgement triggers receipt lookup, not blind resubmission. Never treat a missing receipt after an ambiguous error as proof of noncommit without authoritative reconciliation.

## Session continuity
Persist a logical session ID, last verified source watermark, journal cursor, plan IDs, binding digests, pending event IDs, evidence references and next experiment. Do not persist credentials, lease tokens or live connection handles. On resume verify revisions and lease epoch; stale sessions may reconstruct context but must not inherit write authority. Preserve existing live MCP processes.

## Acceptance matrix
1. Same event twice: one projection, same receipt.
2. Same ID different digest: reject and quarantine conflict.
3. Lost ACK after commit: reconcile original receipt, zero duplicate writes.
4. Out-of-order event: retain gap; contiguous watermark does not advance.
5. Crash before commit: no partial graph state.
6. Source revision change: invalidate dependent bindings only.
7. Issuer revocation: preserve independently authorized shared CAS references.
8. Session restart: reconstruct exact pending inventory; no stale lease reuse.
9. Independent journal replay: exact node/edge identities and digests.
10. Unknown schema or unavailable authority: fail closed.

No tests executed in this pass. Next: implement canonical encoding and golden vectors in an isolated checkout after resource admission; verify live SensorGraph identity through authorized MCP before any projection. This file is a proposed contract, not a database checkpoint.