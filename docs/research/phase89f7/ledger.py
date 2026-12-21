"""Durable sequential-policy custody; not a native execution authorization."""
import hashlib, json, math, re, sqlite3
from contextlib import contextmanager
from envelope import certificate


def identity(s):
    if not isinstance(s,str) or not re.fullmatch(r'[0-9a-f]{64}',s):
        raise ValueError('identity')
    return s


def cost(x):
    if type(x) not in (int,float) or not math.isfinite(x) or not 0 < x <= 1e9:
        raise ValueError('cost')
    return float(x)


class Ledger:
    def __init__(self,path,scope,table,budget=8):
        self.path=str(path); self.scope=identity(scope)
        if type(budget) is not int or not 0<=budget<=10000: raise ValueError('budget')
        rows=[]
        for (s,h),(f,r) in sorted(table.items()):
            if type(s) is not int or not 0<s<=10**9 or type(h) is not int or not 0<=h<=48: raise ValueError('cell')
            rows.append((s,h,cost(f),cost(r)))
        self.table={(s,h):(f,r) for s,h,f,r in rows}; self.budget=budget
        self.config=hashlib.sha256(json.dumps([scope,budget,rows,'envelope-v1'],separators=(',',':')).encode()).hexdigest()
        with self.tx() as d:
            d.execute('CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY CHECK(id=1), pin TEXT NOT NULL)')
            d.execute("CREATE TABLE IF NOT EXISTS probes(id TEXT PRIMARY KEY, scale INTEGER NOT NULL, hits INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','observed','failed')), fresh REAL, reuse REAL, evidence TEXT UNIQUE)")
            d.execute('INSERT OR IGNORE INTO config VALUES(1,?)',(self.config,))
            self.check_config(d)

    @contextmanager
    def tx(self):
        d=sqlite3.connect(self.path,timeout=10,isolation_level=None)
        try:
            d.execute('PRAGMA synchronous=FULL'); d.execute('BEGIN IMMEDIATE')
            yield d
            d.commit()
        except BaseException:
            d.rollback(); raise
        finally: d.close()

    def check_config(self,d):
        if d.execute('SELECT pin FROM config WHERE id=1').fetchone()!=(self.config,): raise ValueError('configuration mismatch')

    def decide(self,request,scale,hits):
        identity(request)
        if type(scale) is not int or not 0<scale<=10**9 or type(hits) is not int or not 0<=hits<=48: return 'fresh'
        with self.tx() as d:
            self.check_config(d)
            if d.execute('SELECT 1 FROM probes WHERE id=?',(request,)).fetchone(): raise ValueError('duplicate reservation')
            rows=d.execute('SELECT state,fresh,reuse FROM probes WHERE scale=? AND hits=?',(scale,hits)).fetchall()
            table=dict(self.table); k=(scale,hits)
            if len(rows)==2 and all(r[0]=='observed' for r in rows):
                table[k]=(min(cost(r[1]) for r in rows),max(cost(r[2]) for r in rows))
            c=certificate(scale,hits,table)
            if c['choice']=='stream_lazy': return 'reuse'
            if c['reason']=='unknown-cell' and scale>=64 and hits>=24 and len(rows)<2 and d.execute('SELECT count(*) FROM probes').fetchone()[0]<self.budget:
                d.execute("INSERT INTO probes(id,scale,hits,state) VALUES(?,?,?,'pending')",(request,scale,hits))
                return 'probe'
            return 'fresh'

    def observe(self,request,fresh,reuse,evidence):
        identity(request); identity(evidence); f,r=cost(fresh),cost(reuse)
        with self.tx() as d:
            self.check_config(d)
            cur=d.execute("UPDATE probes SET state='observed',fresh=?,reuse=?,evidence=? WHERE id=? AND state='pending'",(f,r,evidence,request))
            if cur.rowcount!=1: raise ValueError('not pending')

    def fail(self,request):
        identity(request)
        with self.tx() as d:
            self.check_config(d)
            if d.execute("UPDATE probes SET state='failed' WHERE id=? AND state='pending'",(request,)).rowcount!=1: raise ValueError('not pending')

    def status(self):
        with self.tx() as d:
            self.check_config(d)
            return dict(d.execute('SELECT state,count(*) FROM probes GROUP BY state'))
