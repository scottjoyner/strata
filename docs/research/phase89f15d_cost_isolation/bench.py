"""Research cost isolation: local SQLite CAS, not the protected witness protocol."""
import hashlib, json, sqlite3, tempfile, time, statistics
from pathlib import Path
import numpy as np
from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import dijkstra
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SIZES = (8192, 16384, 32768)
ROUNDS = 7
REUSES = 12

def sha(b): return hashlib.sha256(b).digest()
def timed(f):
    start = time.perf_counter_ns(); value = f(); return value, time.perf_counter_ns()-start

def graph(n):
    rng = np.random.default_rng(100+n)
    u = np.repeat(np.arange(n), 4)
    v = np.column_stack(((np.arange(n)+1)%n, rng.integers(n,size=(n,3)))).ravel()
    g = csr_matrix((rng.integers(1,32,size=len(u)),(u,v)),shape=(n,n))
    g.sort_indices(); edges = g.tocoo(); return g, edges

def proof(edges, d, source):
    # All edges satisfy relaxation; every non-source has a tight incoming edge.
    assert d[source] == 0 and np.all(np.isfinite(d)) and np.all(d >= 0)
    rhs = d[edges.row]+edges.data
    assert np.all(d[edges.col] <= rhs)
    tight = np.zeros(len(d), dtype=bool); tight[edges.col[d[edges.col] == rhs]] = True; tight[source] = True
    assert tight.all()

def main():
    rows = []; comparisons = 0; negative = 0
    for n in SIZES:
        g,e = graph(n)
        for r in range(ROUNDS):
            source = r*31; key = Ed25519PrivateKey.generate(); pub = key.public_key()
            identity = sha(g.indptr.tobytes()+g.indices.tobytes()+g.data.tobytes()+source.to_bytes(8,'big'))
            def compute(): return dijkstra(g,directed=True,indices=source).astype('<f8').tobytes()
            expected = compute()
            with tempfile.TemporaryDirectory() as tmp, sqlite3.connect(Path(tmp)/'cas.db') as db:
                db.execute('pragma synchronous=FULL'); db.execute('create table cas(id blob primary key, payload blob, signature blob)'); db.commit()
                def admit():
                    out=compute(); proof(e,np.frombuffer(out,dtype='<f8'),source); sig=key.sign(identity+sha(out))
                    with db: db.execute('insert into cas values(?,?,?)',(identity,out,sig))
                    return out
                def reuse():
                    out,sig=db.execute('select payload,signature from cas where id=?',(identity,)).fetchone(); pub.verify(sig,identity+sha(out)); return out
                out, acquisition=timed(admit); assert out==expected; comparisons+=1
                fresh=[]; hits=[]
                for i in range(REUSES):
                    for name,fn in ([('fresh',compute),('hit',reuse)] if i%2==0 else [('hit',reuse),('fresh',compute)]):
                        out,ns=timed(fn); assert out==expected; comparisons+=1; (fresh if name=='fresh' else hits).append(ns)
                # Tamper detection on disposable database only.
                with db: db.execute('update cas set payload=? where id=?',(bytes(len(expected)),identity))
                from cryptography.exceptions import InvalidSignature
                try: reuse()
                except InvalidSignature: negative+=1
                else: raise AssertionError('tampered result accepted')
                rows.append(dict(n=n,round=r,acquisition_ns=acquisition,fresh_ns=fresh,reuse_ns=hits))
    report=dict(comparisons=comparisons,tamper_rejections=negative,rows=rows)
    print(json.dumps(report,indent=2))

if __name__=='__main__': main()
