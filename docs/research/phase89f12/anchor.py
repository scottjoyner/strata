"""Trusted separate witness prototype; all callers must use the anchored gate."""
import hashlib, json, pathlib, sqlite3
from contextlib import contextmanager, closing
from lifecycle import Lifecycle
from ingest import require, canon

TABLES = ('config','probes','lifecycle','issuers','lifecycle_audit')

def connect(path):
    d=sqlite3.connect(pathlib.Path(path).resolve().as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=10)
    d.execute('PRAGMA synchronous=FULL')
    return d

def digest(d):
    schema=d.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()
    require({r[1] for r in schema if r[0]=='table'}==set(TABLES),'unexpected schema')
    rows=[(t,d.execute('SELECT * FROM '+t+' ORDER BY 1').fetchall()) for t in TABLES]
    return hashlib.sha256(canon(['strata-anchor-v1',schema,rows])).hexdigest()

def args(cfg):
    return cfg['scope'],{tuple(r[:2]):tuple(r[2:]) for r in cfg['table']},cfg['root'],cfg['initial']

def provision(local,witness,cfg):
    # Explicit new installation only; never an automatic repair operation.
    require(not pathlib.Path(local).exists() and not pathlib.Path(witness).exists(),'already provisioned')
    Lifecycle(local,*args(cfg))
    with closing(connect(local)) as d: head=digest(d)
    with sqlite3.connect(witness) as w:
        w.execute('PRAGMA synchronous=FULL')
        w.execute('CREATE TABLE head(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, digest TEXT NOT NULL)')
        w.execute('INSERT INTO head VALUES(1,0,?)',(head,))

class Anchored:
    def __init__(self,local,witness,cfg,after_witness=None):
        self.local=local; self.witness=witness; self.after_witness=after_witness
        # Never initialize a missing or stale local database on normal open.
        with self.lock() as w:
            with closing(connect(local)) as d, d:
                d.execute('BEGIN IMMEDIATE')
                require(digest(d)==self.head(w)[1],'anchor mismatch')
            self.service=Lifecycle(local,*args(cfg))
            with closing(connect(local)) as d: require(digest(d)==self.head(w)[1],'initialization changed state')
        self.service.ledger.tx=self.tx

    @staticmethod
    def head(w):
        row=w.execute('SELECT revision,digest FROM head WHERE id=1').fetchone()
        require(row is not None,'missing anchor');return row

    @contextmanager
    def lock(self):
        w=connect(self.witness)
        try:
            w.execute('BEGIN IMMEDIATE');yield w
        finally:
            w.rollback();w.close()

    @contextmanager
    def tx(self):
        with self.lock() as w:
            d=connect(self.local)
            try:
                d.execute('BEGIN IMMEDIATE');rev,old=self.head(w)
                require(digest(d)==old,'anchor mismatch')
                yield d
                new=digest(d)
                if new!=old:
                    cur=w.execute('UPDATE head SET revision=?,digest=? WHERE id=1 AND revision=? AND digest=?',(rev+1,new,rev,old))
                    require(cur.rowcount==1,'anchor CAS')
                    # Witness commits FIRST. A failure before local commit leaves
                    # the receiver unavailable, not silently restored to old trust.
                    w.commit()
                    if self.after_witness: self.after_witness()
                d.commit()
            except BaseException:
                d.rollback();raise
            finally:d.close()

    def call(self,op,*a):
        require(op in ('decide','accept','control','status'),'operation')
        return getattr(self.service,op)(*a)
