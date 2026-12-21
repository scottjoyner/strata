#!/usr/bin/env python3
"""Research-only transactional policy state with a same-host rollback witness."""
import hashlib
import json
import os
import pathlib
import sqlite3
import tempfile

class PolicyReject(Exception):
    pass

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def strict_json(raw):
    def pairs(items):
        obj = {}
        for k, v in items:
            if k in obj:
                raise PolicyReject("duplicate-json-key")
            obj[k] = v
        return obj
    try:
        return json.loads(raw, object_pairs_hook=pairs)
    except PolicyReject:
        raise
    except Exception as exc:
        raise PolicyReject("invalid-json") from exc

def write_witness(path, seq, tip_hash, state):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "schema": "phase89l-local-witness-v1",
        "sequence": seq,
        "tip_hash": tip_hash,
        "state_sha256": sha(canonical(state).encode()),
    }
    fd, tmp = tempfile.mkstemp(prefix=".witness-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(canonical(record) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

class PolicyStore:
    def __init__(self, db_path, witness_path, initial_epoch=1, initial_pins=None, approved_additions=None):
        self.db_path = pathlib.Path(db_path)
        self.witness_path = pathlib.Path(witness_path)
        self.approved_additions = frozenset(approved_additions or [])
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.witness_path.parent.mkdir(parents=True, exist_ok=True)
        self._schema()
        self._initialize(initial_epoch, initial_pins or [])
        self.verify()

    def _connect(self):
        c = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA busy_timeout=10000")
        c.execute("PRAGMA synchronous=FULL")
        return c

    def _schema(self):
        c = self._connect()
        try:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript("""
                CREATE TABLE IF NOT EXISTS policy (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    state_json TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    tip_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    sequence INTEGER PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE,
                    body_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL UNIQUE
                );
            """)
        finally:
            c.close()

    def _initialize(self, epoch, pins):
        c = self._connect()
        try:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT state_json,sequence,tip_hash FROM policy WHERE singleton=1").fetchone()
            if row:
                c.execute("COMMIT")
                return
            if c.execute("SELECT count(*) FROM events").fetchone()[0]:
                raise PolicyReject("partial-genesis")
            if self.witness_path.exists():
                raise PolicyReject("orphan-witness")
            if type(epoch) is not int or epoch < 1:
                raise PolicyReject("invalid-initial-epoch")
            if len(set(pins)) != len(pins) or not all(isinstance(x, str) and len(x) == 64 and all(c in "0123456789abcdef" for c in x) for x in pins):
                raise PolicyReject("invalid-initial-pins")
            state = {
                "generation": 0,
                "minimum_epoch": epoch,
                "trust_revision": 0,
                "pinned_keys": sorted(pins),
                "revoked_keys": [],
            }
            event = {
                "event_id": "genesis",
                "kind": "genesis",
                "payload": {"minimum_epoch": epoch, "pinned_keys": sorted(pins)},
                "state": state,
            }
            body = canonical(event)
            record_hash = sha(("phase89l-event-v1\0" + "0" * 64 + body).encode())
            c.execute(
                "INSERT INTO events VALUES(1,?,?,?,?)",
                ("genesis", body, "0" * 64, record_hash),
            )
            c.execute(
                "INSERT INTO policy VALUES(1,?,?,?)",
                (canonical(state), 1, record_hash),
            )
            # Witness first: a crash before DB commit deliberately causes HOLD.
            write_witness(self.witness_path, 1, record_hash, state)
            c.execute("COMMIT")
        except Exception:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()

    def _verify_conn(self, c):
        rows = c.execute(
            "SELECT sequence,event_id,body_json,previous_hash,record_hash FROM events ORDER BY sequence"
        ).fetchall()
        if not rows:
            raise PolicyReject("journal-empty")
        prev = "0" * 64
        state = None
        for expected, row in enumerate(rows, 1):
            seq, event_id, body_json, previous_hash, record_hash = row
            if seq != expected or previous_hash != prev:
                raise PolicyReject("journal-sequence-or-link")
            event = strict_json(body_json)
            if canonical(event) != body_json:
                raise PolicyReject("journal-noncanonical")
            if event.get("event_id") != event_id:
                raise PolicyReject("journal-event-id")
            expected_hash = sha(("phase89l-event-v1\0" + prev + body_json).encode())
            if expected_hash != record_hash:
                raise PolicyReject("journal-hash")
            state = event.get("state")
            if not isinstance(state, dict):
                raise PolicyReject("journal-state")
            prev = record_hash

        policy = c.execute(
            "SELECT state_json,sequence,tip_hash FROM policy WHERE singleton=1"
        ).fetchone()
        if not policy:
            raise PolicyReject("policy-missing")
        state_json, sequence, tip_hash = policy
        if sequence != len(rows) or tip_hash != prev:
            raise PolicyReject("policy-tip-mismatch")
        current = strict_json(state_json)
        if canonical(current) != state_json or current != state:
            raise PolicyReject("policy-state-mismatch")
        if type(current.get("generation")) is not int or current["generation"] < 0:
            raise PolicyReject("generation-invalid")
        if type(current.get("minimum_epoch")) is not int or current["minimum_epoch"] < 1:
            raise PolicyReject("epoch-invalid")
        if type(current.get("trust_revision")) is not int or current["trust_revision"] < 0:
            raise PolicyReject("trust-revision-invalid")
        pinned = current.get("pinned_keys")
        revoked = current.get("revoked_keys")
        if not isinstance(pinned, list) or pinned != sorted(set(pinned)):
            raise PolicyReject("pins-invalid")
        if not isinstance(revoked, list) or revoked != sorted(set(revoked)):
            raise PolicyReject("revocations-invalid")
        if not set(revoked).issubset(set(pinned)):
            raise PolicyReject("revocation-not-pinned")
        if self.witness_path.is_symlink() or not self.witness_path.is_file():
            raise PolicyReject("witness-missing-or-unsafe")
        witness = strict_json(self.witness_path.read_text())
        expected_witness = {
            "schema": "phase89l-local-witness-v1",
            "sequence": sequence,
            "tip_hash": tip_hash,
            "state_sha256": sha(canonical(current).encode()),
        }
        if witness != expected_witness:
            raise PolicyReject("witness-diverged-or-rollback")
        return current, sequence, tip_hash

    def verify(self):
        c = self._connect()
        try:
            return self._verify_conn(c)
        finally:
            c.close()

    def apply(self, event_id, kind, payload, expected_generation, fault_after_witness=False):
        if not isinstance(event_id, str) or not event_id or len(event_id) > 128:
            raise PolicyReject("event-id-invalid")
        if not isinstance(payload, dict):
            raise PolicyReject("payload-invalid")
        c = self._connect()
        try:
            c.execute("BEGIN IMMEDIATE")
            state, sequence, previous = self._verify_conn(c)
            existing = c.execute(
                "SELECT body_json FROM events WHERE event_id=?", (event_id,)
            ).fetchone()
            if existing:
                old = strict_json(existing[0])
                if old.get("kind") == kind and old.get("payload") == payload:
                    c.execute("COMMIT")
                    return {"idempotent": True, "state": state, "sequence": sequence}
                raise PolicyReject("event-id-conflict")
            if expected_generation != state["generation"]:
                raise PolicyReject("stale-controller-generation")
            next_state = json.loads(canonical(state))
            if kind == "advance-minimum-epoch":
                new = payload.get("minimum_epoch")
                if type(new) is not int or new <= state["minimum_epoch"]:
                    raise PolicyReject("epoch-must-increase")
                next_state["minimum_epoch"] = new
            elif kind == "revoke-key":
                key = payload.get("key_id")
                if not isinstance(key, str) or key not in state["pinned_keys"]:
                    raise PolicyReject("key-not-pinned")
                if key in state["revoked_keys"]:
                    raise PolicyReject("key-already-revoked")
                next_state["revoked_keys"] = sorted(state["revoked_keys"] + [key])
                next_state["trust_revision"] += 1
            elif kind == "pin-key":
                key = payload.get("key_id")
                if not isinstance(key, str) or len(key) != 64 or any(c not in "0123456789abcdef" for c in key):
                    raise PolicyReject("key-id-invalid")
                if key in state["revoked_keys"]:
                    raise PolicyReject("revoked-key-cannot-be-repinned")
                if key not in self.approved_additions:
                    raise PolicyReject("key-not-preapproved")
                if key in state["pinned_keys"]:
                    raise PolicyReject("key-already-pinned")
                next_state["pinned_keys"] = sorted(state["pinned_keys"] + [key])
                next_state["trust_revision"] += 1
            else:
                raise PolicyReject("unknown-policy-event")
            next_state["generation"] += 1
            event = {
                "event_id": event_id,
                "kind": kind,
                "payload": payload,
                "state": next_state,
            }
            body = canonical(event)
            record_hash = sha(("phase89l-event-v1\0" + previous + body).encode())
            seq = sequence + 1
            c.execute(
                "INSERT INTO events VALUES(?,?,?,?,?)",
                (seq, event_id, body, previous, record_hash),
            )
            c.execute(
                "UPDATE policy SET state_json=?,sequence=?,tip_hash=? WHERE singleton=1",
                (canonical(next_state), seq, record_hash),
            )
            # Witness is updated before DB commit; interruption yields fail-closed divergence.
            write_witness(self.witness_path, seq, record_hash, next_state)
            if fault_after_witness:
                os._exit(86)
            c.execute("COMMIT")
            return {"idempotent": False, "state": next_state, "sequence": seq}
        except Exception:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()