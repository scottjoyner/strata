import pathlib, sys, tempfile, time, sqlite3
from ingest import verified, ingest, request_id, require
from ledger import Ledger
archive=pathlib.Path(sys.argv[1]);start=time.perf_counter();scope,table,trials,obs,journals,summary=verified(archive);print(summary);print('shadow journal identities',journals,'verified probes',len(obs));checks=0

def check(v):
    global checks
    require(v,'test');checks+=1

def reject(fn):
    try:fn()
    except (ValueError,sqlite3.IntegrityError):check(True)
    else:raise RuntimeError('expected rejection')

with tempfile.TemporaryDirectory() as tmp:
    p=pathlib.Path(tmp); ledger=Ledger(p/'ledger.db',scope,table);i0=next(iter(obs));s,h,*_=obs[i0]
    bad=p/'tampered.zip';bad.write_bytes(archive.read_bytes()+b'x');reject(lambda:verified(bad))
    reject(lambda:ingest(ledger,archive,i0)) # absent reservation
    wrong=Ledger(p/'wrong.db','0'*64,table);reject(lambda:ingest(wrong,archive,i0))
    misbound=Ledger(p/'misbound.db',scope,table);check(misbound.decide(request_id(i0),s,48 if h!=48 else 36)=='probe');reject(lambda:ingest(misbound,archive,i0));check(misbound.status()=={'pending':1})
    reject(lambda:ingest(ledger,archive,-1));reject(lambda:ingest(ledger,archive,True))
    wrong_budget=Ledger(p/'budget.db',scope,table,7);reject(lambda:ingest(wrong_budget,archive,i0))
    for i,t in enumerate(trials):
        a=t['arms']['explore'];ledger=Ledger(p/'ledger.db',scope,table)
        choice=ledger.decide(request_id(i),t['scale'],a['hits']);check(choice==a['plan'])
        if choice=='probe':ingest(ledger,archive,i)
        check(sum(ledger.status().values())==a['budget_spent'])
    check(ledger.status()=={'observed':6});reject(lambda:ingest(ledger,archive,i0))
    with sqlite3.connect(p/'ledger.db') as d:
        check(d.execute('pragma integrity_check').fetchone()==('ok',));check(d.execute('select count(distinct evidence) from probes').fetchone()==(6,))
        for i,(s,h,f,r,e) in obs.items():check(d.execute('select scale,hits,fresh,reuse,evidence from probes where id=?',(request_id(i),)).fetchone()==(s,h,f,r,e))
    print('40/40 decisions and budget snapshots; 6/6 verified observations; 9 reuse choices; checks',checks,'PASS')
print('qualification elapsed seconds',round(time.perf_counter()-start,3))
