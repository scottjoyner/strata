#!/usr/bin/env python3
"""Reproduce Phase 89F.16C event-identity and payload-fingerprint vectors."""
from __future__ import annotations

import hashlib
import struct
import uuid


def lp(raw: bytes) -> bytes:
    if len(raw) > 0xFFFFFFFF:
        raise ValueError("length overflow")
    return struct.pack("<I", len(raw)) + raw


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def event_vector() -> tuple[bytes, str]:
    namespace = b"strata-projection"
    journal_id = uuid.UUID("12345678-1234-5678-9abc-def012345678").bytes
    sequence = 42
    preimage = (
        b"magnitude.sensorgraph.projection-event.v1\0"
        + lp(namespace)
        + journal_id
        + struct.pack("<Q", sequence)
    )
    return preimage, "89293e3754b2de70b1050da2c81f6085daeb78d972c8615b6547f5edbaa7a71d"


def payload_vector() -> tuple[bytes, str]:
    schema = b"magnitude.strata.journal-export.v2"
    fields = [
        lp(schema),
        struct.pack("<Q", 42),
        bytes.fromhex("11" * 32),  # receipt_id
        bytes.fromhex("22" * 32),  # previous_hash
        bytes.fromhex("33" * 32),  # chain_hash
        bytes.fromhex("44" * 32),  # plan_id
        b"\x01" + bytes.fromhex("55" * 32),  # session_id
        b"\x01" + bytes.fromhex("66" * 32),  # identity provenance
        b"\x01" + struct.pack("<Q", 7),  # generation
        struct.pack("<Q", 2048),  # instruction_count
        struct.pack("<Q", 8),  # output_count
        struct.pack("<I", 1),  # source_count
        struct.pack("<I", 101),  # source_id
        struct.pack("<Q", 41),  # source_version
        bytes.fromhex("77" * 32),  # query identity
        bytes.fromhex("88" * 32),  # snapshot identity
        bytes.fromhex("99" * 32),  # evidence receipt
        bytes.fromhex("aa" * 32),  # capsule digest
    ]
    preimage = (
        b"magnitude.sensorgraph.projection-payload.v1\0"
        + b"".join(fields)
    )
    return preimage, "809ad764bbb49d14bbacf2b532d2c9f0cd4ec00ca5c073498dcb8043fa50dd1c"


def main() -> None:
    event, event_expected = event_vector()
    payload, payload_expected = payload_vector()
    assert len(event) == 87
    assert digest(event) == event_expected
    assert len(payload) == 453
    assert digest(payload) == payload_expected
    print("event_preimage_bytes=87")
    print(f"event_preimage_sha256={digest(event)}")
    print(f"event_id={event_expected}")
    print("payload_preimage_bytes=453")
    print(f"payload_preimage_sha256={digest(payload)}")
    print(f"payload_digest={payload_expected}")
    print("golden_vectors=2/2 PASS")


if __name__ == "__main__":
    main()