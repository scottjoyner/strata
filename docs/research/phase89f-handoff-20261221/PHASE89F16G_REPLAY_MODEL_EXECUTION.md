# Phase 89F.16G — Replay-state reference model execution
Status: **15/15 reference checks PASS**. Executed with Python 3 on x1-370. This is a single-process, in-memory executable state-machine model; it does not qualify persistent database transactions, Ed25519 verification, cross-process concurrency, live SensorGraph access or rollback detection.

## Executed scenarios
1. First valid receipt accepted.
2. Exact duplicate returns the original duplicate acknowledgment.
3. Receipt inventory remains unique.
4. Same sequence with changed digest is rejected as a fork conflict.
5. Sequence gap is rejected.
6. Simulated pre-commit failure leaves state unchanged.
7. Head and receipt inventory remain unchanged after pre-commit failure.
8. Simulated lost acknowledgment occurs after commit.
9. Committed head and receipt remain present after acknowledgment loss.
10. Exact retry resolves to the original acknowledgment.
11. Reused transaction ID with changed content is rejected.
12. Source-version rollback is rejected.
13. Same-version result divergence is rejected.
14. Revoked/advanced session epoch blocks an old receipt.
15. Stale policy epoch is rejected.

Executable model: `replay_state_reference.py`.
Run: `python3 replay_state_reference.py`.
Output: `replay_state_reference_checks=15/15 PASS`.

## What this establishes
The state transition order and expected decisions are represented in executable form. In the model, receipt insertion, transaction uniqueness and stream-head advancement occur together after all pre-commit checks. The lost-ACK case demonstrates why retry must consult durable state instead of recomputing or resubmitting under a new identity.

## What it does not establish
- The dictionaries are process memory and disappear on restart.
- RLock serializes only threads in this one process; no multi-process or database isolation test was run.
- The model assumes upstream signature and issuer-policy verification; it does not verify cryptographic signatures.
- It does not authenticate SensorGraph source query results or prove snapshot consistency.
- It does not detect whole-database rollback using an external monotonic anchor.
- It is a reference model, not an integration into Magnitude or SensorGraph.

## Next qualification
Port the state machine to a durable transactional adapter. Use unique constraints on stream+sequence and stream+transaction_id, serializable transaction or compare-and-swap head revision, immutable receipt rows, and ACK only after commit/read-back. Add process-kill recovery tests, concurrent same-sequence races, lost ACK, sequence gap/fork, policy rotation, persistent session revocation and independent rollback anchor tests. Run only in disposable staging after resource admission is healthy.

Operational note: no live SensorGraph query or database mutation was performed. The active Magnitude WIP and AssistX worktrees remain unmodified by this reference-model pass.