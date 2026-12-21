"""Matched-budget prospective allocation with deliberately imperfect forecasts."""
import itertools,json,pathlib,sys,time,base64
import adaptive as a
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
P=pathlib.Path(__file__).resolve().parent
N=(10240,16384,20480,24576,28672,30720,32768)
F=(8,16,48,32,32,48,48)
S=(31,37,41,43,47,53,59)
ARMS=('fresh','first_fit','economic','ranked')
LIMIT=(2,524288)

def freeze():
    table=a.calibration();rows=[]
    for n,h,s in zip(N,F,S):
        t=(n-8192)/24576;lo,hi,setup=[x+(y-x)*t for x,y in zip(table[8192],table[32768])]
        value=n*(h*(lo-hi)-setup)
        rows.append(dict(n=n,source=s,forecast=h,bytes=8*n,predicted_ns=value,eligible=value>=.10*h*lo*n))
    def feasible(ix):return len(ix)<=LIMIT[0] and sum(rows[i]['bytes'] for i in ix)<=LIMIT[1]
    selected={}
    for arm in ('first_fit','economic'):
        ix=[]
        for i,r in enumerate(rows):
            if (arm=='first_fit' or r['eligible']) and feasible(ix+[i]):ix.append(i)
        selected[arm]=ix
    candidates=[ix for k in range(LIMIT[0]+1) for ix in itertools.combinations(range(len(rows)),k) if feasible(ix) and all(rows[i]['eligible'] for i in ix)]
    selected['ranked']=list(max(candidates,key=lambda ix:sum(rows[i]['predicted_ns'] for i in ix)))
    return dict(rows=rows,selected=selected,limits=list(LIMIT),parent=a.PIN)

def run(dest,scenario):
    dest.mkdir();plan=freeze();raw=q.canon(plan);(dest/'plan.json').write_bytes(raw)
    # Realized horizons are not inputs to freeze(). Both scenarios are constructed stress tests.
    h=(8,16,40,32,24,40,48) if scenario=='aligned' else (16,8,48,40,32,2,2)
    root,key=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate();rp,ip=q.public(root),q.public(key)
    rt=q.sha(q.canon([q.runtime(),q.filehash(__file__),q.filehash(P/'cas.py')]))
    cfg=dict(root=rp,issuers=[ip],runtime=rt,scope=q.sha(q.canon([rp,ip,rt])),sizes=list(N),max_entries=LIMIT[0],max_bytes=LIMIT[1])
    clients={arm:a.Client(dest/(arm+'.db'),cfg) for arm in ARMS[1:]};results=[];checks=0
    try:
        for i,(r,actual) in enumerate(zip(plan['rows'],h)):
            n,s=r['n'],r['source'];g=q.graph(n);expected=q.oracle(g,s)
            req=q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(g),n=n,source=s,runtime=rt));eid=q.sha(q.canon([req,ip]));times={}
            for arm in ARMS[i%4:]+ARMS[:i%4]:
                cache=i in plan['selected'].get(arm,[]);start=time.perf_counter_ns();out,seed=q.timed(lambda:q.fresh(req,g,rp,rt));q.need(out==expected)
                if cache:
                    rec=q.sign(key,b'output',dict(request=q.sha(q.canon(req)),output=q.sha(out),bytes=len(out),fresh_ns=seed,runtime=rt))
                    clients[arm].call(dict(op='put',request=req,receipt=rec,issuer=ip,output=base64.b64encode(out).decode()))
                for _ in range(actual):
                    if cache:
                        v=clients[arm].call(dict(op='get',id=eid));val=q.reuse(req,g,rp,ip,rt,v['receipt'],base64.b64decode(v['output'],validate=True))
                    else:val=q.fresh(req,g,rp,rt)
                    q.need(val==expected)
                times[arm]=time.perf_counter_ns()-start;checks+=actual+1
            for arm,c in clients.items():
                selected=[j for j in plan['selected'][arm] if j<=i];st=c.call(dict(op='status'));q.need(st['entries']==len(selected) and st['bytes']==sum(plan['rows'][j]['bytes'] for j in selected))
            results.append(dict(index=i,actual=actual,output_sha=q.sha(expected),elapsed_ns=times))
        states={arm:c.call(dict(op='status')) for arm,c in clients.items()}
    finally:
        for c in clients.values():c.close()
    totals={arm:sum(r['elapsed_ns'][arm] for r in results) for arm in ARMS}
    e=dict(scenario=scenario,plan_sha=q.sha(raw),config=cfg,results=results,totals_ns=totals,states=states,checks=checks)
    (dest/'evidence.json').write_text(json.dumps(q.sign(root,b'ranked-benchmark',e),indent=2)+'\n');(dest/'root.txt').write_text(rp+'\n')
    print(json.dumps(dict(scenario=scenario,checks=checks,selected=plan['selected'],totals_ms={k:v/1e6 for k,v in totals.items()},savings_pct={k:100*(1-v/totals['fresh']) for k,v in totals.items()},bytes={k:v['bytes'] for k,v in states.items()}),indent=2))

if __name__=='__main__':run(pathlib.Path(sys.argv[1]),sys.argv[2])
