#!/usr/bin/env python3
"""In-memory reference model for Phase 89F.16F replay/session acceptance.

This is not a persistent store, signature verifier, or live DB adapter.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256
from threading import RLock
from typing import Dict, Tuple

Stream = Tuple[str, str, int, str, int, str, int]


class Reject(ValueError):
    pass


@dataclass(frozen=True)
class Receipt:
    stream: Stream
    sequence: int
    envelope_digest: str
    result_digest: str
    snapshot_id: str
    query_identity: str
    transaction_id: str
    source_version: int
    session_epoch: int
    policy_epoch: int


@dataclass
class Head:
    sequence: int = 0
    envelope_digest: str = ""
    result_digest: str = ""
    snapshot_id: str = ""
    query_identity: str = ""
    source_version: int = 0
    policy_epoch: int = 0


class ReplayRegistry:
    """Atomic reference semantics; replace maps with a transactional database."""

    def __init__(self, accepted_policy_epoch: int = 1):
        self._heads: Dict[Stream, Head] = {}
        self._receipts: Dict[Tuple[Stream, int], Receipt] = {}
        self._transactions: Dict[Tuple[Stream, str], str] = {}
        self._session_epochs: Dict[Tuple[str, str, int, str], int] = {}
        self._accepted_policy_epoch = accepted_policy_epoch
        self._lock = RLock()

    def register_session(
        self, issuer: str, key: str, source: int, session_hash: str, epoch: int
    ) -> None:
        if not issuer or not key or source <= 0 or not session_hash or epoch <= 0:
            raise Reject("invalid session registration")
        with self._lock:
            self._session_epochs[(issuer, key, source, session_hash)] = epoch

    def accept(
        self,
        r: Receipt,
        *,
        fail_before_commit: bool = False,
        lose_ack_after_commit: bool = False,
    ) -> str:
        if (
            r.sequence <= 0
            or r.source_version <= 0
            or r.session_epoch <= 0
            or r.policy_epoch <= 0
            or len(r.envelope_digest) != 64
            or len(r.result_digest) != 64
            or not r.snapshot_id
            or not r.query_identity
            or not r.transaction_id
        ):
            raise Reject("invalid receipt fields")

        issuer, key, _key_epoch, _namespace, source, session_hash, _epoch = r.stream
        with self._lock:
            active_epoch = self._session_epochs.get((issuer, key, source, session_hash))
            if active_epoch is None or active_epoch != r.session_epoch:
                raise Reject("inactive session epoch")
            if r.policy_epoch != self._accepted_policy_epoch:
                raise Reject("stale policy epoch")

            key_seq = (r.stream, r.sequence)
            old = self._receipts.get(key_seq)
            if old is not None:
                if old == r:
                    return "ACK_DUPLICATE"
                raise Reject("FORK_CONFLICT")

            head = self._heads.get(r.stream, Head())
            if r.sequence != head.sequence + 1:
                raise Reject("SEQUENCE_GAP_OR_STALE_REPLAY")

            tx_key = (r.stream, r.transaction_id)
            tx_digest = self._transactions.get(tx_key)
            if tx_digest is not None:
                if tx_digest != r.envelope_digest:
                    raise Reject("TRANSACTION_ID_CONFLICT")
                raise Reject("TRANSACTION_ALREADY_USED")

            if r.source_version < head.source_version:
                raise Reject("SOURCE_VERSION_ROLLBACK")
            if r.source_version == head.source_version and head.source_version:
                if (r.snapshot_id, r.query_identity, r.result_digest) != (
                    head.snapshot_id,
                    head.query_identity,
                    head.result_digest,
                ):
                    raise Reject("SAME_VERSION_DIVERGENCE")

            next_head = Head(
                r.sequence,
                r.envelope_digest,
                r.result_digest,
                r.snapshot_id,
                r.query_identity,
                r.source_version,
                r.policy_epoch,
            )
            # Simulated failure occurs before any persistent state mutation.
            if fail_before_commit:
                raise Reject("SIMULATED_PRECOMMIT_CRASH")

            self._receipts[key_seq] = r
            self._transactions[tx_key] = r.envelope_digest
            self._heads[r.stream] = next_head
            if lose_ack_after_commit:
                raise TimeoutError("SIMULATED_ACK_LOSS_AFTER_COMMIT")
            return "ACK_COMMITTED"

    def head(self, stream: Stream) -> Head:
        with self._lock:
            return replace(self._heads.get(stream, Head()))

    def receipt_count(self, stream: Stream) -> int:
        with self._lock:
            return sum(1 for key in self._receipts if key[0] == stream)


def fixture() -> tuple[ReplayRegistry, Stream, Receipt]:
    registry = ReplayRegistry()
    stream = ("issuer-a", "key-a", 1, "observations", 101, "session-a", 3)
    registry.register_session("issuer-a", "key-a", 101, "session-a", 3)
    receipt = Receipt(
        stream,
        1,
        sha256(b"envelope-1").hexdigest(),
        sha256(b"result-1").hexdigest(),
        "snapshot-1",
        "query-1",
        "txn-1",
        10,
        3,
        1,
    )
    return registry, stream, receipt


def expect_reject(fn, expected: str) -> None:
    try:
        fn()
    except Reject as error:
        assert str(error) == expected, (str(error), expected)
    else:
        raise AssertionError(f"expected rejection: {expected}")


def main() -> None:
    checks = 0
    registry, stream, first = fixture()

    assert registry.accept(first) == "ACK_COMMITTED"
    checks += 1
    assert registry.accept(first) == "ACK_DUPLICATE"
    checks += 1
    assert registry.receipt_count(stream) == 1
    checks += 1

    altered = replace(first, envelope_digest=sha256(b"altered").hexdigest())
    expect_reject(lambda: registry.accept(altered), "FORK_CONFLICT")
    checks += 1

    gap = replace(
        first,
        sequence=3,
        transaction_id="txn-3",
        envelope_digest=sha256(b"e3").hexdigest(),
    )
    expect_reject(lambda: registry.accept(gap), "SEQUENCE_GAP_OR_STALE_REPLAY")
    checks += 1

    precommit = replace(
        first,
        sequence=2,
        source_version=11,
        transaction_id="txn-precommit",
        envelope_digest=sha256(b"e-precommit").hexdigest(),
    )
    expect_reject(
        lambda: registry.accept(precommit, fail_before_commit=True),
        "SIMULATED_PRECOMMIT_CRASH",
    )
    checks += 1
    assert registry.head(stream).sequence == 1
    assert registry.receipt_count(stream) == 1
    checks += 1

    second = replace(
        first,
        sequence=2,
        source_version=10,
        transaction_id="txn-2",
        envelope_digest=sha256(b"envelope-2").hexdigest(),
    )
    try:
        registry.accept(second, lose_ack_after_commit=True)
    except TimeoutError:
        checks += 1
    else:
        raise AssertionError("ACK loss not simulated")
    assert registry.head(stream).sequence == 2
    assert registry.receipt_count(stream) == 2
    checks += 1
    assert registry.accept(second) == "ACK_DUPLICATE"
    checks += 1

    tx_conflict = replace(
        second,
        sequence=3,
        source_version=11,
        envelope_digest=sha256(b"envelope-3").hexdigest(),
    )
    expect_reject(lambda: registry.accept(tx_conflict), "TRANSACTION_ID_CONFLICT")
    checks += 1

    rollback = replace(
        second,
        sequence=3,
        source_version=9,
        transaction_id="txn-3",
        envelope_digest=sha256(b"envelope-4").hexdigest(),
    )
    expect_reject(lambda: registry.accept(rollback), "SOURCE_VERSION_ROLLBACK")
    checks += 1

    divergence = replace(
        second,
        sequence=3,
        source_version=10,
        transaction_id="txn-3",
        envelope_digest=sha256(b"envelope-5").hexdigest(),
        result_digest=sha256(b"different-result").hexdigest(),
    )
    expect_reject(lambda: registry.accept(divergence), "SAME_VERSION_DIVERGENCE")
    checks += 1

    registry.register_session("issuer-a", "key-a", 101, "session-a", 4)
    expect_reject(lambda: registry.accept(second), "inactive session epoch")
    checks += 1

    reg2, _stream2, new_receipt = fixture()
    expect_reject(
        lambda: reg2.accept(replace(new_receipt, policy_epoch=2)),
        "stale policy epoch",
    )
    checks += 1

    print(f"replay_state_reference_checks={checks}/15 PASS")
    print(
        "scope=single-process in-memory model; persistence/signatures/live DB/"
        "multi-process concurrency NOT qualified"
    )


if __name__ == "__main__":
    main()