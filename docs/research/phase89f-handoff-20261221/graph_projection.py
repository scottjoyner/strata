#!/usr/bin/env python3
"""Local SQLite shadow projection, never production authority.

The caller must authenticate source revisions and choose the issuer pin.
Single host/database durability only; no protection from privileged rollback.
"""
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from graph_policy import canonical, solve
from graph_provenance import Context, Reject, key_id, require, sign, verify


class Projection:
    def __init__(self, path):
        self.path = str(path)
        with closing(self.connect()) as c:
            require(c.execute('PRAGMA journal_mode=WAL').fetchone()[0] == 'wal', 'WAL required')
            c.executescript('''
                CREATE TABLE IF NOT EXISTS challenges (
                    nonce TEXT PRIMARY KEY, source TEXT NOT NULL, revision TEXT NOT NULL,
                    issuer TEXT NOT NULL, request_hash TEXT NOT NULL, expires INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS receipts (
                    nonce TEXT PRIMARY KEY REFERENCES challenges(nonce),
                    digest TEXT NOT NULL UNIQUE, envelope TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS graph_nodes (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, properties TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS graph_edges (
                    source TEXT NOT NULL REFERENCES graph_nodes(id),
                    target TEXT NOT NULL REFERENCES graph_nodes(id),
                    kind TEXT NOT NULL, PRIMARY KEY(source,target,kind)
                );
            ''')

    def connect(self):
        c = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        c.execute('PRAGMA foreign_keys=ON')
        c.execute('PRAGMA synchronous=FULL')
        return c

    @contextmanager
    def transaction(self):
        with closing(self.connect()) as c:
            c.execute('BEGIN IMMEDIATE')
            try:
                yield c
                c.commit()
            except BaseException:
                c.rollback()
                raise

    def issue(self, request, source, revision, pin, ttl=300):
        require(type(ttl) is int and 1 <= ttl <= 3600, 'invalid TTL')
        ctx = Context(source, revision, secrets.token_hex(32))
        ctx.fields()
        request_hash = solve(request)['request_sha256']
        with self.transaction() as c:
            c.execute('INSERT INTO challenges VALUES(?,?,?,?,?,?)',
                      (ctx.challenge, source, revision, key_id(pin), request_hash,
                       int(time.time()) + ttl))
        return ctx

    @staticmethod
    def projection(ctx, result):
        sid = 'source:' + hashlib.sha256(canonical([ctx.source,ctx.revision]).encode()).hexdigest()
        rid = 'receipt:' + result['receipt_sha256']
        nodes = [(sid, 'SourceRevision', canonical({'source':ctx.source,'revision':ctx.revision})),
                 (rid, 'VerifiedPolicyReceipt', canonical({'issuer':result['issuer'],
                     'request_sha256':result['policy']['request_sha256'],
                     'answer':result['policy']['answer'], 'scope':result['scope']}))]
        return nodes, (sid, rid, 'derived_receipt')

    def consume(self, envelope, request, ctx, pin, *, _fault=None):
        # Verify before taking the write lock; bind against stored issuance inside it.
        result = verify(envelope, request, ctx, pin)
        nodes, edge = self.projection(ctx, result)
        with self.transaction() as c:
            row = c.execute('SELECT source,revision,issuer,request_hash,expires FROM challenges WHERE nonce=?',
                            (ctx.challenge,)).fetchone()
            require(row is not None, 'unknown challenge')
            require(row[:4] == (ctx.source,ctx.revision,result['issuer'],result['policy']['request_sha256']),
                    'issuance mismatch')
            existing = c.execute('SELECT digest,envelope FROM receipts WHERE nonce=?',(ctx.challenge,)).fetchone()
            replay = existing is not None
            if replay:
                require(existing == (result['receipt_sha256'],envelope), 'challenge already consumed')
            else:
                require(int(time.time()) < row[4], 'challenge expired')
                c.execute('INSERT INTO receipts VALUES(?,?,?)',(ctx.challenge,result['receipt_sha256'],envelope))
                for node in nodes:
                    c.execute('INSERT INTO graph_nodes VALUES(?,?,?) ON CONFLICT(id) DO NOTHING',node)
                c.execute('INSERT INTO graph_edges VALUES(?,?,?)',edge)
            # Never silently heal mismatched graph data, including on ACK replay.
            for node in nodes:
                require(c.execute('SELECT id,kind,properties FROM graph_nodes WHERE id=?',(node[0],)).fetchone()==node,
                        'projection node mismatch')
            require(c.execute('SELECT source,target,kind FROM graph_edges WHERE source=? AND target=? AND kind=?',edge).fetchone()==edge,
                    'projection edge mismatch')
            if _fault == 'before_commit':
                os._exit(81)
        if _fault == 'after_commit':
            os._exit(82)
        return {'receipt_sha256':result['receipt_sha256'],'replayed':replay,'projection':'local_shadow'}


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name)/'shadow.sqlite'
        self.p = Projection(self.db)
        self.key = Ed25519PrivateKey.generate(); self.pin = self.key.public_key()
        self.req = dict(nodes=['a','b'],edges=[['a','b',3]],source='a',target='b',query='shortest_distance')
        self.ctx = self.p.issue(self.req,'fixture','a'*64,self.pin)
        self.env = sign(self.req,self.ctx,self.key)

    def consume(self, p=None):
        return (p or self.p).consume(self.env,self.req,self.ctx,self.pin)

    def counts(self):
        with closing(self.p.connect()) as c:
            return tuple(c.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in ('receipts','graph_nodes','graph_edges'))

    def test_commit_and_restart_retry(self):
        self.assertFalse(self.consume()['replayed']); self.assertEqual(self.counts(),(1,2,1))
        self.assertTrue(self.consume(Projection(self.db))['replayed']); self.assertEqual(self.counts(),(1,2,1))

    def test_concurrent_delivery(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.consume(),range(8)))
        self.assertEqual(sum(not r['replayed'] for r in results),1); self.assertEqual(self.counts(),(1,2,1))

    def test_unknown_challenge(self):
        ctx = Context('fixture','a'*64,'b'*64)
        with self.assertRaisesRegex(Reject,'unknown challenge'):
            self.p.consume(sign(self.req,ctx,self.key),self.req,ctx,self.pin)
        self.assertEqual(self.counts(),(0,0,0))

    def test_request_substitution(self):
        req = dict(self.req,target='a')
        with self.assertRaisesRegex(Reject,'issuance mismatch'):
            self.p.consume(sign(req,self.ctx,self.key),req,self.ctx,self.pin)
        self.assertEqual(self.counts(),(0,0,0)); self.consume()

    def test_issuer_substitution(self):
        k = Ed25519PrivateKey.generate()
        with self.assertRaisesRegex(Reject,'issuance mismatch'):
            self.p.consume(sign(self.req,self.ctx,k),self.req,self.ctx,k.public_key())
        self.assertEqual(self.counts(),(0,0,0))

    def test_source_substitution(self):
        ctx = Context('other','a'*64,self.ctx.challenge)
        with self.assertRaisesRegex(Reject,'issuance mismatch'):
            self.p.consume(sign(self.req,ctx,self.key),self.req,ctx,self.pin)
        self.assertEqual(self.counts(),(0,0,0))

    def test_expiry_and_ack_replay(self):
        self.consume()
        with closing(self.p.connect()) as c: c.execute('UPDATE challenges SET expires=0')
        self.assertTrue(self.consume()['replayed'])
        ctx = self.p.issue(self.req,'fixture','a'*64,self.pin)
        with closing(self.p.connect()) as c: c.execute('UPDATE challenges SET expires=0 WHERE nonce=?',(ctx.challenge,))
        with self.assertRaisesRegex(Reject,'expired'):
            self.p.consume(sign(self.req,ctx,self.key),self.req,ctx,self.pin)
        self.assertEqual(self.counts(),(1,2,1))

    def test_tamper_detection(self):
        self.consume()
        with closing(self.p.connect()) as c: c.execute("UPDATE graph_nodes SET properties='{}' WHERE kind='VerifiedPolicyReceipt'")
        with self.assertRaisesRegex(Reject,'projection node mismatch'): self.consume()

    def test_source_revision_dedup(self):
        self.consume(); ctx = self.p.issue(self.req,'fixture','a'*64,self.pin)
        self.p.consume(sign(self.req,ctx,self.key),self.req,ctx,self.pin)
        self.assertEqual(self.counts(),(2,3,2))

    def crash(self, point):
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        payload = canonical([str(self.db),self.env,self.req,self.ctx.fields(),self.pin.public_bytes(Encoding.Raw,PublicFormat.Raw).hex(),point])
        code = ('import json,sys; from graph_projection import Projection,Context; '
                'from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey; '
                'd,e,r,c,k,p=json.loads(sys.stdin.read()); Projection(d).consume(e,r,Context(**c),Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)),_fault=p)')
        return subprocess.run([sys.executable,'-c',code],input=payload,text=True,cwd=Path(__file__).parent,timeout=10).returncode

    def test_process_exit_before_commit(self):
        self.assertEqual(self.crash('before_commit'),81); self.assertEqual(self.counts(),(0,0,0))
        self.assertFalse(self.consume(Projection(self.db))['replayed'])

    def test_process_exit_after_commit(self):
        self.assertEqual(self.crash('after_commit'),82); self.assertEqual(self.counts(),(1,2,1))
        self.assertTrue(self.consume(Projection(self.db))['replayed'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
