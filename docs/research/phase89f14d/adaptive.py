"""Prospective held-out economic admission; local research only."""
import base64,json,pathlib,statistics,subprocess,sys,time,zipfile
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
P=pathlib.Path(__file__).resolve().parent
PIN='fbfe7ced374ffb8c0db754b9c8f497c887b06d3d413df17a572ea814d6d2a381'
SIZES=(4096,12288,24576,28672,30720,49152)
HORIZONS=(2,16,32)
LIMITS=(2,524288)

def calibration():
    q.need(q.filehash(P/'parent.zip')==PIN);rows=[]
    with zipfile.ZipFile(P/'parent.zip') as z:
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,n=line.split('  ',1);q.need(q.sha(z.read(n.removeprefix('./')))==h)
        for i,pin in enumerate(('004154a7c2cc3c828f1dab53d1a98c84daacd739d4d39119ef472930269f6a2b','ce5b18eb50da002cf98cf19dc0af51dd3c34b1e5f05b31b4f5d60acad0835d56'),1):
            e=q.check(pin,b'cas-benchmark',json.loads(z.read(f'run{i}/evidence.json')));rows.extend(e['rows'])
    table={}
    for n in (8192,32768):
        rr=[r for r in rows if r['n']==n];q.need(len(rr)==4)
        table[n]=[.9*min(statistics.median(v[0] for v in r['pairs'])/n for r in rr),1.1*max(statistics.median(v[1] for v in r['pairs'])/n for r in rr),1.1*max((r['sign_ns']+r['put_ns'])/n for r in rr)]
    return table

def choose(n,h,table,used,limits):
    if not 8192<=n<=32768:return 'fresh','outside-calibration'
    t=(n-8192)/(32768-8192);lo,hi,setup=[a+(b-a)*t for a,b in zip(table[8192],table[32768])]
    if h*(lo-hi)-setup < .10*h*lo:return 'fresh','economic-margin'
    if used[0]>=limits[0]:return 'fresh','entry-budget'
    if used[1]+8*n>limits[1]:return 'fresh','byte-budget'
    return 'cache','admitted'

def plan(table):
    rows=[];used=[0,0]
    for n in SIZES:
        for h,s in zip(HORIZONS,(11,19,27)):
            route,reason=choose(n,h,table,used,LIMITS)
            if route=='cache':used[0]+=1;used[1]+=8*n
            rows.append(dict(n=n,source=s,h=h,route=route,reason=reason,reserved=list(used)))
    return rows

class Client:
    def __init__(self,db,cfg):
        self.p=subprocess.Popen([sys.executable,str(P/'cas.py'),str(db),q.canon(cfg).decode()],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        self.call(dict(op='status'))
    def call(self,x):
        self.p.stdin.write(q.canon(x)+b'\n');self.p.stdin.flush();r=json.loads(self.p.stdout.readline());q.need(r['ok']);return r['result']
    def close(self):
        self.p.stdin.close();self.p.stdout.close();q.need(self.p.wait(timeout=10)==0)

def run(dest):
    dest.mkdir();table=calibration();plans=plan(table)
    frozen=dict(calibration=table,plan=plans,limits=LIMITS,parent=PIN);raw=q.canon(frozen);(dest/'plan.json').write_bytes(raw)
    # Calibration and all decisions are frozen before generating test graphs.
    q.need(any(r['route']=='cache' for r in plans));q.need(any(r['reason']=='entry-budget' for r in plans))
    q.need(choose(24576,32,table,(0,0),(2,1))==('fresh','byte-budget'))
    root,issuer=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate();rp,ip=q.public(root),q.public(issuer);rt=q.sha(q.canon([q.runtime(),q.filehash(__file__),q.filehash(P/'cas.py')]));cfg=dict(root=rp,issuers=[ip],runtime=rt,scope=q.sha(q.canon([rp,ip,rt])),sizes=list(SIZES),max_entries=LIMITS[0],max_bytes=LIMITS[1])
    adaptive=Client(dest/'adaptive.db',cfg);always=Client(dest/'always.db',{**cfg,'max_entries':len(plans),'max_bytes':8*sum(r['n'] for r in plans)})
    results=[];checks=0
    try:
        for k,r in enumerate(plans):
            n,s,h=r['n'],r['source'],r['h'];g=q.graph(n);expected=q.oracle(g,s);req=q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(g),n=n,source=s,runtime=rt));eid=q.sha(q.canon([req,ip]));arms={}
            def execute(client,cache):
                start=time.perf_counter_ns();out,seed=q.timed(lambda:q.fresh(req,g,rp,rt));q.need(out==expected)
                if cache:
                    rec=q.sign(issuer,b'output',dict(request=q.sha(q.canon(req)),output=q.sha(out),bytes=len(out),fresh_ns=seed,runtime=rt))
                    client.call(dict(op='put',request=req,receipt=rec,issuer=ip,output=base64.b64encode(out).decode()))
                for _ in range(h):
                    if cache:
                        v=client.call(dict(op='get',id=eid));val=q.reuse(req,g,rp,ip,rt,v['receipt'],base64.b64decode(v['output'],validate=True))
                    else:val=q.fresh(req,g,rp,rt)
                    q.need(val==expected)
                return time.perf_counter_ns()-start
            # Rotate arm order to reduce systematic warm-cache bias.
            order=['fresh','adaptive','always'];order=order[k%3:]+order[:k%3]
            for arm in order:
                arms[arm]=execute(adaptive if arm=='adaptive' else always,arm=='always' or (arm=='adaptive' and r['route']=='cache'));checks+=h+1
            st=adaptive.call(dict(op='status'));q.need([st['entries'],st['bytes']]==r['reserved'])
            results.append({**r,'elapsed_ns':arms,'output_sha':q.sha(expected)})
        a=adaptive.call(dict(op='status'));b=always.call(dict(op='status'));q.need(a['entries']<=LIMITS[0] and a['bytes']<=LIMITS[1]);q.need(b['entries']==len(plans))
    finally:adaptive.close();always.close()
    totals={arm:sum(r['elapsed_ns'][arm] for r in results) for arm in ('fresh','adaptive','always')}
    e=dict(plan_sha=q.sha(raw),config=cfg,results=results,totals_ns=totals,output_checks=checks,adaptive_state=a,always_state=b)
    (dest/'evidence.json').write_text(json.dumps(q.sign(root,b'adaptive-benchmark',e),indent=2)+'\n');(dest/'root.txt').write_text(rp+'\n')
    print(json.dumps(dict(totals_ms={k:v/1e6 for k,v in totals.items()},adaptive_savings_pct=100*(1-totals['adaptive']/totals['fresh']),always_savings_pct=100*(1-totals['always']/totals['fresh']),output_checks=checks,admitted=a['entries'],adaptive_bytes=a['bytes'],always_bytes=b['bytes'],decisions=[(r['n'],r['h'],r['reason']) for r in results]),indent=2))

if __name__=='__main__':run(pathlib.Path(sys.argv[1]))
