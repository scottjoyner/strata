"""Online recurrence admission versus equal-quota frozen policies, research only."""
import base64,json,math,pathlib,sqlite3,sys,time
import ranked as r
import adaptive as a
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
P=pathlib.Path(__file__).resolve().parent
PIN='c7869e8aa2c23d0dc17a79d258bbd8b08b0d9cd48375412457361b6e30055093'
ARMS=('fresh','first_fit','economic','ranked','online')

def thresholds():
    t=a.calibration();out=[]
    for n in r.N:
        f=(n-8192)/24576;lo,hi,setup=[x+(y-x)*f for x,y in zip(t[8192],t[32768])]
        margin=.9*lo-hi;out.append(max(3,math.ceil(setup/margin)) if margin>0 else None)
    return out

class Online:
    def __init__(self,limits,trigger,sizes):
        self.limits=limits;self.trigger=trigger;self.sizes=sizes;self.count=[0]*len(sizes);self.selected=set();self.used=0
    def step(self,i):
        self.count[i]+=1
        if i in self.selected:return 'get'
        t=self.trigger[i];b=8*self.sizes[i]
        if t is not None and self.count[i]>=t and len(self.selected)<self.limits[0] and self.used+b<=self.limits[1]:
            self.selected.add(i);self.used+=b;return 'put'
        return 'fresh'

def trace(scenario):
    h=(8,16,40,32,24,40,48) if scenario=='aligned' else (16,8,48,40,32,2,2)
    return [i for j in range(max(h)+1) for i,x in enumerate(h) if j<=x]

def routes(scenario,plan):
    policy=Online(r.LIMIT,thresholds(),r.N);seen=set();out=[]
    for i in trace(scenario):
        row={'fresh':'fresh','online':policy.step(i)}
        for arm in ARMS[1:-1]:row[arm]=('get' if i in seen else 'put') if i in plan['selected'][arm] else 'fresh'
        seen.add(i);out.append(row)
    return out

def controls():
    assert q.filehash(P/'predecessor.zip')==PIN
    # Same observed prefix, same decisions; no horizon or forecast input to Online.
    x,y=Online(r.LIMIT,thresholds(),r.N),Online(r.LIMIT,thresholds(),r.N)
    assert [x.step(i) for i in trace('aligned')[:21]]==[y.step(i) for i in trace('stress')[:21]]
    z=Online((2,1),[1],[10240]);assert z.step(0)=='fresh' and not z.selected
    z=Online((1,100),[1,1],[2,2]);assert [z.step(i) for i in (0,1,0)]==['put','fresh','get']

def run(dest,scenario):
    controls();dest.mkdir();plan=r.freeze();triggers=thresholds();frozen=dict(plan=plan,thresholds=triggers,parent=PIN);(dest/'plan.json').write_bytes(q.canon(frozen))
    root,key=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate();rp,ip=q.public(root),q.public(key);rt=q.sha(q.canon([q.runtime(),q.filehash(__file__),q.filehash(P/'cas.py')]));cfg=dict(root=rp,issuers=[ip],runtime=rt,scope=q.sha(q.canon([rp,ip,rt])),sizes=list(r.N),max_entries=r.LIMIT[0],max_bytes=r.LIMIT[1])
    gs=[q.graph(n) for n in r.N];expected=[q.oracle(g,s) for g,s in zip(gs,r.S)];reqs=[q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(g),n=n,source=s,runtime=rt)) for g,n,s in zip(gs,r.N,r.S)]
    clients={arm:a.Client(dest/(arm+'.db'),cfg) for arm in ARMS[1:]};policy=Online(r.LIMIT,triggers,r.N);seen=set();events=[]
    try:
        for k,i in enumerate(trace(scenario)):
            g,req,ex=gs[i],reqs[i],expected[i];eid=q.sha(q.canon([req,ip]));actions={'fresh':'fresh','online':policy.step(i)}
            for arm in ARMS[1:-1]:actions[arm]=('get' if i in seen else 'put') if i in plan['selected'][arm] else 'fresh'
            seen.add(i);elapsed={}
            for arm in ARMS[k%len(ARMS):]+ARMS[:k%len(ARMS)]:
                start=time.perf_counter_ns();action=actions[arm]
                if action=='get':
                    v=clients[arm].call(dict(op='get',id=eid));out=q.reuse(req,g,rp,ip,rt,v['receipt'],base64.b64decode(v['output'],validate=True))
                else:
                    out,ns=q.timed(lambda:q.fresh(req,g,rp,rt))
                    if action=='put':
                        receipt=q.sign(key,b'output',dict(request=q.sha(q.canon(req)),output=q.sha(out),bytes=len(out),fresh_ns=ns,runtime=rt));clients[arm].call(dict(op='put',request=req,receipt=receipt,issuer=ip,output=base64.b64encode(out).decode()))
                q.need(out==ex);elapsed[arm]=time.perf_counter_ns()-start
            events.append(dict(index=i,actions=actions,elapsed_ns=elapsed))
        states={arm:c.call(dict(op='status')) for arm,c in clients.items()}
    finally:
        for c in clients.values():c.close()
    totals={arm:sum(e['elapsed_ns'][arm] for e in events) for arm in ARMS};e=dict(scenario=scenario,plan_sha=q.sha(q.canon(frozen)),config=cfg,events=events,outputs=[q.sha(v) for v in expected],states=states,totals_ns=totals,checks=len(events)*len(ARMS));(dest/'evidence.json').write_text(json.dumps(q.sign(root,b'online-benchmark',e),indent=2)+'\n');(dest/'root.txt').write_text(rp+'\n');print(json.dumps(summary(e),indent=2))

def summary(e):
    ts=e['totals_ns'];return dict(scenario=e['scenario'],checks=e['checks'],totals_ms={k:v/1e6 for k,v in ts.items()},savings_pct={k:100*(1-v/ts['fresh']) for k,v in ts.items()},admissions={arm:[{'index':v['index'],'vertex_count':r.N[v['index']],'event':k+1,'observations':sum(x['index']==v['index'] for x in e['events'][:k+1])} for k,v in enumerate(e['events']) if v['actions'][arm]=='put'] for arm in ARMS[1:]},bytes={k:v['bytes'] for k,v in e['states'].items()})

def audit(dest,pin):
    controls();obj=json.loads((dest/'evidence.json').read_text());raw=obj['payload'].encode();assert len(raw)<262144;Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(obj['signature']),q.D+b'online-benchmark\0'+raw);e=json.loads(raw);assert raw==q.canon(e);cfg=e['config'];assert cfg['root']==pin
    plan=r.freeze();frozen=dict(plan=plan,thresholds=thresholds(),parent=PIN);assert (dest/'plan.json').read_bytes()==q.canon(frozen) and q.sha(q.canon(frozen))==e['plan_sha'];seq=trace(e['scenario']);expected=routes(e['scenario'],plan);assert len(seq)==len(e['events']) and e['checks']==len(seq)*len(ARMS)
    hashes=[q.sha(q.oracle(q.graph(n),s)) for n,s in zip(r.N,r.S)];assert hashes==e['outputs']
    for i,actions,v in zip(seq,expected,e['events']):assert i==v['index'] and actions==v['actions'] and set(v['elapsed_ns'])==set(ARMS) and all(type(t) is int and t>0 for t in v['elapsed_ns'].values())
    assert e['totals_ns']=={arm:sum(v['elapsed_ns'][arm] for v in e['events']) for arm in ARMS}
    entries=0
    for arm in ARMS[1:]:
        want={v['index'] for v in e['events'] if v['actions'][arm]=='put'};seen=set();ops=set();total=0
        with sqlite3.connect((dest/(arm+'.db')).resolve().as_uri()+'?mode=ro',uri=True) as d:
            assert d.execute('pragma integrity_check').fetchone()==('ok',) and not d.execute('pragma foreign_key_check').fetchall();assert json.loads(d.execute('select value from config').fetchone()[0])==cfg
            for eid,req,ip,rec,h,out in d.execute('select e.id,e.request,e.issuer,e.receipt,e.hash,b.output from entries e join blobs b on e.hash=b.hash'):
                req=json.loads(req);rec=json.loads(rec);x=q.check(pin,b'request',req);i=r.N.index(x['n']);assert x['source']==r.S[i] and i not in seen and ip in cfg['issuers'];assert eid==q.sha(q.canon([req,ip])) and q.sha(out)==h==hashes[i];assert q.reuse(req,q.graph(x['n']),pin,ip,cfg['runtime'],rec,out)==out;seen.add(i);ops.add(q.sha(q.canon(['put',req,rec,ip,h])));total+=len(out)
            assert seen==want and len(seen)<=r.LIMIT[0] and total<=r.LIMIT[1];assert d.execute('select count(*) from blobs').fetchone()==(len(seen),) and d.execute('select count(*) from quarantine').fetchone()==(0,)
            prev=q.sha(q.canon(cfg));journal=d.execute('select revision,previous,operation,head from journal order by revision').fetchall();assert len(journal)==len(seen)
            for j,(rev,old,op,h) in enumerate(journal,1):assert rev==j and old==prev and op in ops and h==q.sha(q.canon(['cas-witness-v1',rev,old,op]));ops.remove(op);prev=h
            assert not ops and e['states'][arm]==dict(revision=len(seen),head=prev,entries=len(seen),blobs=len(seen),bytes=total,quarantined=0);entries+=len(seen)
    print(f'PASS: {len(seq)} event routes x 5 arms, 7 oracle outputs, {entries} signed entries and journal mutations, quotas, signed timing envelope; 3 policy controls')

if __name__=='__main__':
    if sys.argv[1]=='run':run(pathlib.Path(sys.argv[2]),sys.argv[3])
    else:audit(pathlib.Path(sys.argv[2]),sys.argv[3])
