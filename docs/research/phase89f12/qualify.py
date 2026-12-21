"""Qualification against frozen historical certificates, no new native execution."""
import concurrent.futures as cf, json, os, pathlib, shutil, sqlite3, subprocess, sys, tempfile, time, zipfile
from anchor import Anchored, provision, connect, digest
from ingest import request_id
P=pathlib.Path(__file__).resolve().parent
E=json.loads((P/'parent/public_evidence.json').read_text()); CFG=E['config']; A,B=E['issuers']; C=E['controls']
with zipfile.ZipFile(P/'parent/parent89f3.zip') as z: TRIALS=json.loads(z.read('trials.json'))
CHECKS=0

def check(ok):
    global CHECKS
    if not ok: raise AssertionError(CHECKS+1)
    CHECKS+=1

def reject(fn):
    try:fn()
    except (ValueError,sqlite3.Error):check(True)
    else:raise AssertionError('expected rejection')

def submit(g,op,c):return g.call(op,c['payload'].encode(),bytes.fromhex(c['signature']))
def head(p):
    with connect(p) as d:return Anchored.head(d)
def copy(a,b):shutil.copyfile(a,b)
def open_gate(l,w,hook=None):return Anchored(l,w,CFG,hook)
def setup(p):
    p.mkdir();l=p/'local.db';w=p/'witness.db';provision(l,w,CFG);return l,w

def child(l,w):
    # Exit only after external witness commit; local transaction remains uncommitted.
    g=open_gate(l,w,lambda:os._exit(23));submit(g,'control',C[0]);raise AssertionError('missing crash')

def main():
    start=time.perf_counter(); timings=[]
    with tempfile.TemporaryDirectory() as td:
        p=pathlib.Path(td);l,w=setup(p/'replay');g=open_gate(l,w);check(head(w)[0]==0);before=p/'genesis.db';copy(l,before)
        seen=0; rotate_snapshot=None; checkpoints=[]
        for i,t in enumerate(TRIALS):
            a=t['arms']['explore'];g=open_gate(l,w);h0=head(w);t0=time.perf_counter_ns();choice=g.call('decide',request_id(i),t['scale'],a['hits']);timings.append((time.perf_counter_ns()-t0)/1e6);check(choice==a['plan'])
            check(head(w)[0]==h0[0]+(choice=='probe'))
            if str(i) in A['certificates']:
                if seen==3:
                    rotate_snapshot=p/'pre-rotate.db';copy(l,rotate_snapshot);submit(g,'control',C[0]);check(head(w)[0]==h0[0]+2)
                old=head(w);submit(g,'accept',(A if seen<3 else B)['certificates'][str(i)]);check(head(w)[0]==old[0]+1);seen+=1
            check(sum(g.call('status')['budget'].values())==a['budget_spent'])
            checkpoints.append(head(w)[0])
        pre_revoke=p/'pre-revoke.db';copy(l,pre_revoke);submit(g,'control',C[1]);check(head(w)[0]==14)
        final=g.call('status');check(final==json.loads((P/'parent/results.json').read_text())['final_state']);check(seen==6)
        latest=p/'latest.db';copy(l,latest);held=head(w)
        for snapshot in (before,rotate_snapshot,pre_revoke):
            copy(snapshot,l);reject(lambda:open_gate(l,w));reject(lambda:g.call('status'));reject(lambda:g.call('decide',request_id(99),128,48));reject(lambda:submit(g,'accept',A['certificates'][list(A['certificates'])[3]]));reject(lambda:submit(g,'control',C[0]));check(head(w)==held)
            copy(latest,l);check(open_gate(l,w).call('status')==final)
        # Tampering at unchanged issuer revision must also fail closed.
        for sql in ("UPDATE probes SET fresh=fresh+1 WHERE state='observed'", "DELETE FROM probes WHERE id=(SELECT min(id) FROM probes)", "DELETE FROM lifecycle_audit WHERE n=1", "DELETE FROM issuers WHERE key=(SELECT min(key) FROM issuers)", "UPDATE lifecycle SET active='"+A['public']+"'", "CREATE TABLE injected(x)"):
            with sqlite3.connect(l) as d:d.execute(sql)
            reject(lambda:open_gate(l,w));check(head(w)==held);copy(latest,l)
        l.unlink();reject(lambda:open_gate(l,w));check(not l.exists());copy(latest,l)
        wbak=p/'saved-witness.db';copy(w,wbak);w.unlink();reject(lambda:open_gate(l,w));check(not w.exists());copy(wbak,w)
        reject(lambda:provision(l,w,CFG));check(open_gate(l,w).call('status')==final)
        # Before-witness rejection changes neither store.
        reject(lambda:submit(open_gate(l,w),'control',C[1]));check(head(w)==held)
        # After-witness/pre-local-commit failure: process exit without Python cleanup.
        cl,cw=setup(p/'crash');prior=head(cw);q=subprocess.run([sys.executable,__file__,'crash',str(cl),str(cw)],timeout=10);check(q.returncode==23);check(head(cw)[0]==prior[0]+1)
        with connect(cl) as d:check(digest(d)==prior[1]);check(d.execute('PRAGMA integrity_check').fetchone()==('ok',))
        reject(lambda:open_gate(cl,cw));reject(lambda:provision(cl,cw,CFG))
        # Parallel callers on distinct connections. The anchor tracks each mutation.
        rl,rw=setup(p/'race');first=next(iter(A['certificates']));x=json.loads(A['certificates'][first]['payload']);rg=open_gate(rl,rw);check(rg.call('decide',x['request'],x['scale'],x['hits'])=='probe')
        def accept():
            try:submit(open_gate(rl,rw),'accept',A['certificates'][first]);return True
            except (ValueError,sqlite3.Error):return False
        with cf.ThreadPoolExecutor(8) as pool:results=list(pool.map(lambda _:accept(),range(16)))
        check(sum(results)==1);check(head(rw)[0]==2);check(open_gate(rl,rw).call('status')['budget']=={'observed':1})
        # Witness state alone is trusted: demonstrate that dual rollback is NOT prevented.
        dl,dw=setup(p/'dual');oldl=p/'old-local';oldw=p/'old-witness';copy(dl,oldl);copy(dw,oldw);submit(open_gate(dl,dw),'control',C[0]);copy(oldl,dl);copy(oldw,dw);check(open_gate(dl,dw).call('status')['active']==A['public'])
        result=dict(checks=CHECKS,decisions=40,observations=seen,witness_revision=held[0],final_digest=held[1],rollback_snapshots=3,tamper_cases=6,crash_exit=q.returncode,parallel_attempts=len(results),parallel_accepts=sum(results),dual_rollback_detected=False,decision_ms_total=sum(timings),elapsed_seconds=time.perf_counter()-start)
        print(json.dumps(result,indent=2));(P/'results.json').write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='crash':child(*sys.argv[2:])
    else:main()
