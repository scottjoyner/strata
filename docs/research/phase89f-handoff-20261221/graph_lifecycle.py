#!/usr/bin/env python3
"""Local shadow activation gate; historical projection is not authorization.

An authorized caller must supply source revisions and issuer quarantine decisions.
No live source authentication, remote witness, or protection against privileged
SQLite rollback. A returned activation is a point-in-time observation, not a lease.
"""
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from graph_projection import Projection
from graph_provenance import Context, Reject, key_id, require, sign, verify


class Lifecycle(Projection):
    def __init__(self, path):
        super().__init__(path)
        with closing(self.connect()) as c:
            c.executescript('''
                CREATE TABLE IF NOT EXISTS source_revisions (
                    source TEXT NOT NULL, generation INTEGER NOT NULL CHECK(generation>0),
                    revision TEXT NOT NULL, PRIMARY KEY(source,generation), UNIQUE(source,revision)
                );
                CREATE TABLE IF NOT EXISTS quarantines (
                    source TEXT NOT NULL, issuer TEXT NOT NULL, PRIMARY KEY(source,issuer)
                );
                CREATE TABLE IF NOT EXISTS activations (
                    digest TEXT PRIMARY KEY REFERENCES receipts(digest),
                    source TEXT NOT NULL, generation INTEGER NOT NULL,
                    FOREIGN KEY(source,generation) REFERENCES source_revisions(source,generation)
                );
            ''')

    def advance(self, source, revision, expected_generation):
        Context(source,revision,'0'*64).fields()
        require(type(expected_generation) is int and expected_generation >= 0, 'invalid generation')
        with self.transaction() as c:
            head = self.head(c,source)
            generation = head[0] if head else 0
            require(generation == expected_generation, 'stale generation')
            require(c.execute('SELECT 1 FROM source_revisions WHERE source=? AND revision=?',
                              (source,revision)).fetchone() is None, 'revision already published')
            c.execute('INSERT INTO source_revisions VALUES(?,?,?)',(source,generation+1,revision))
        return generation+1

    @staticmethod
    def head(c,source):
        return c.execute('SELECT generation,revision FROM source_revisions WHERE source=? ORDER BY generation DESC LIMIT 1',
                         (source,)).fetchone()

    def quarantine(self, source, pin):
        Context(source,'0'*64,'0'*64).fields()
        with self.transaction() as c:
            c.execute('INSERT INTO quarantines VALUES(?,?) ON CONFLICT DO NOTHING',(source,key_id(pin)))

    def gate(self, envelope, request, ctx, pin, *, activate=False):
        """Check current policy and exact historical projection in one transaction.

        Shadow receipts may still arrive after invalidation; they cannot activate.
        Readback uses the same gate as activation and never caches eligibility.
        """
        result = verify(envelope,request,ctx,pin)
        digest = result['receipt_sha256']
        nodes, edge = self.projection(ctx,result)
        with self.transaction() as c:
            head = self.head(c,ctx.source)
            require(head is not None and head[1] == ctx.revision, 'source revision not current')
            require(c.execute('SELECT 1 FROM quarantines WHERE source=? AND issuer=?',
                              (ctx.source,result['issuer'])).fetchone() is None, 'issuer quarantined')
            stored = c.execute('''SELECT r.digest,r.envelope,ch.source,ch.revision,ch.issuer,ch.request_hash
                                  FROM receipts r JOIN challenges ch ON r.nonce=ch.nonce WHERE r.nonce=?''',
                               (ctx.challenge,)).fetchone()
            require(stored == (digest,envelope,ctx.source,ctx.revision,result['issuer'],
                               result['policy']['request_sha256']), 'receipt not committed or mismatched')
            for node in nodes:
                require(c.execute('SELECT id,kind,properties FROM graph_nodes WHERE id=?',(node[0],)).fetchone()==node,
                        'projection node mismatch')
            require(c.execute('SELECT source,target,kind FROM graph_edges WHERE source=? AND target=? AND kind=?',edge).fetchone()==edge,
                    'projection edge mismatch')
            previous = c.execute('SELECT source,generation FROM activations WHERE digest=?',(digest,)).fetchone()
            if previous is None and activate:
                c.execute('INSERT INTO activations VALUES(?,?,?)',(digest,ctx.source,head[0]))
            else:
                require(previous == (ctx.source,head[0]), 'activation absent or mismatched')
            return {'receipt_sha256':digest,'source_generation':head[0],
                    'answer':result['policy']['answer'],'scope':'local_shadow_point_in_time'}


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name)/'shadow.sqlite'
        self.p = Lifecycle(self.db)
        self.k = Ed25519PrivateKey.generate()
        self.req = dict(nodes=['a','b'],edges=[['a','b',3]],source='a',target='b',query='shortest_distance')
        self.p.advance('source','a'*64,0)

    def receipt(self, key=None, source='source', revision='a'*64, consume=True):
        key = key or self.k; pin = key.public_key()
        ctx = self.p.issue(self.req,source,revision,pin)
        envelope = sign(self.req,ctx,key)
        if consume: self.p.consume(envelope,self.req,ctx,pin)
        return envelope,self.req,ctx,pin

    def counts(self):
        with closing(self.p.connect()) as c:
            return tuple(c.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in ('receipts','activations','source_revisions'))

    def test_activation_restart_retry(self):
        r = self.receipt(); first = self.p.gate(*r,activate=True)
        self.assertEqual(first,Lifecycle(self.db).gate(*r))
        self.assertEqual(first,self.p.gate(*r,activate=True)); self.assertEqual(self.counts(),(1,1,1))

    def test_no_unactivated_read(self):
        with self.assertRaisesRegex(Reject,'activation absent'): self.p.gate(*self.receipt())

    def test_no_uncommitted_activation(self):
        with self.assertRaisesRegex(Reject,'receipt not committed'): self.p.gate(*self.receipt(consume=False),activate=True)
        self.assertEqual(self.counts(),(0,0,1))

    def test_revision_invalidation_and_history(self):
        old = self.receipt(); self.p.gate(*old,activate=True)
        self.p.advance('source','b'*64,1)
        for activate in (False,True):
            with self.assertRaisesRegex(Reject,'revision not current'): self.p.gate(*old,activate=activate)
        new = self.receipt(revision='b'*64); self.p.gate(*new,activate=True)
        self.assertEqual(self.counts(),(2,2,2))
        with self.assertRaisesRegex(Reject,'revision already published'): self.p.advance('source','a'*64,2)

    def test_late_old_receipt(self):
        old = self.receipt(consume=False); self.p.advance('source','b'*64,1)
        self.p.consume(*old)
        with self.assertRaisesRegex(Reject,'revision not current'): self.p.gate(*old,activate=True)
        self.assertEqual(self.counts(),(1,0,2))

    def test_quarantine_scope_and_restart(self):
        a = self.receipt(); b = self.receipt(key=Ed25519PrivateKey.generate())
        self.p.advance('other','a'*64,0); c = self.receipt(source='other')
        for r in (a,b,c): self.p.gate(*r,activate=True)
        self.p.quarantine('source',self.k.public_key()); self.p.quarantine('source',self.k.public_key())
        p = Lifecycle(self.db)
        with self.assertRaisesRegex(Reject,'issuer quarantined'): p.gate(*a)
        p.gate(*b); p.gate(*c); self.assertEqual(self.counts(),(3,3,2))
        self.p.advance('source','b'*64,1)
        with self.assertRaisesRegex(Reject,'issuer quarantined'): self.p.gate(*self.receipt(revision='b'*64),activate=True)

    def test_concurrent_revision_CAS(self):
        def advance(rev):
            try: return self.p.advance('source',rev,1)
            except Reject as exc: return str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(advance,['b'*64,'c'*64]))
        self.assertCountEqual(outcomes,[2,'stale generation']); self.assertEqual(self.counts(),(0,0,2))

    def test_concurrent_activation(self):
        r = self.receipt()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.p.gate(*r,activate=True),range(8)))
        self.assertTrue(all(x==results[0] for x in results)); self.assertEqual(self.counts(),(1,1,1))

    def test_projection_tamper(self):
        r = self.receipt(); self.p.gate(*r,activate=True)
        with closing(self.p.connect()) as c: c.execute('DELETE FROM graph_edges')
        with self.assertRaisesRegex(Reject,'projection edge mismatch'): self.p.gate(*r)

    def test_unknown_source_and_invalid_generation(self):
        with self.assertRaisesRegex(Reject,'revision not current'): self.p.gate(*self.receipt(source='unregistered'),activate=True)
        with self.assertRaisesRegex(Reject,'invalid generation'): self.p.advance('source','b'*64,True)
        with self.assertRaisesRegex(Reject,'stale generation'): self.p.advance('source','b'*64,0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
