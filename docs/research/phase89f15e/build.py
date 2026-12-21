"""Generate experiment from exact benchmark source in pinned parent archive."""
import policy as m,zipfile,pathlib
m.calibration();P=m.P
with zipfile.ZipFile(P/'parent.zip') as z:s=z.read('bench.py').decode()
def replace(a,b):
    global s
    assert s.count(a)==1,a;s=s.replace(a,b)
replace('import checkpoint as c,protected_live as p,qualify as q','import checkpoint as c,protected_live as p,qualify as q,policy as m')
replace("SIZES=(4096,16384,65536); ARMS=('fresh','legacy','compact'); PREFILL=16; REPEATS=8",'ARMS=m.ARMS')
a=s.index('    ids(p.R);');b=s.index('def run(dest):',a)
s=s[:a]+'''    ids(p.R);b=pathlib.Path(b);x=json.load(sys.stdin);cfg=x['config'];key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(x['issuer_key']));rt=cfg['runtime'];root=cfg['root'];ip=cfg['issuers'][0];pol={a:m.Policy(a,x['table']) for a in ARMS};gs={n:q.graph(n) for n,s in m.KEYS};expected=[q.oracle(gs[n],s) for n,s in m.KEYS];rows=[]
    def gate(a,cmd):return c.gate(b/'receiver'/f'{a}.db',b/f'{a}.sock',cmd)
    for k,i in enumerate(m.trace(x['scenario'])):
        n,s=m.KEYS[i];g=gs[n];req=x['requests'][i];oid=p.digest([req,ip]);actions={};elapsed={}
        for a in ARMS[k%4:]+ARMS[:k%4]:
            start=time.perf_counter_ns();action=pol[a].step(i);actions[a]=action
            if action=='get':
                v=gate(a,dict(op='get',id=oid));assert v['issuer']==ip;out=q.reuse(req,g,root,ip,rt,v['receipt'],base64.b64decode(v['output'],validate=True))
            else:
                out,ns=q.timed(lambda:q.fresh(req,g,root,rt))
                if action=='put':
                    rec=q.sign(key,b'output',dict(request=p.digest(req),output=q.sha(out),bytes=len(out),fresh_ns=ns,runtime=rt));assert gate(a,dict(op='put',request=req,receipt=rec,issuer=ip,output=base64.b64encode(out).decode()))['status']=='acknowledged'
            assert out==expected[i];elapsed[a]=time.perf_counter_ns()-start
        rows.append(dict(index=i,actions=actions,elapsed_ns=elapsed))
    print(json.dumps(dict(events=rows,checks=len(rows)*4,outputs=[q.sha(v) for v in expected],states={a:gate(a,dict(op='head')) for a in ARMS[1:]})),flush=True)
'''+s[b:]
replace('def run(dest):','def run(dest,scenario):')
replace('dest.mkdir();root,key','dest.mkdir();table=m.calibration();m.controls(table);frozen=dict(table=table,keys=m.KEYS,limits=m.LIMIT,parent=m.PIN);(dest/\'plan.json\').write_bytes(q.canon(frozen));root,key')
replace('sizes=[128,*SIZES],max_entries=22,max_bytes=2097152','sizes=sorted({n for n,s in m.KEYS}),max_entries=m.LIMIT[0],max_bytes=m.LIMIT[1]')
replace('[(128,i) for i in range(PREFILL)]+[(n,s) for n in SIZES for s in (11,19)]','m.KEYS')
replace("('bench.py','checkpoint.py','protected_live.py','qualify.py','live.py')","('experiment.py','policy.py','checkpoint.py','protected_live.py','qualify.py','live.py')")
replace("[('legacy',p),('compact',c)]","[(a,c) for a in ARMS[1:]]")
replace('from bench import ids','from experiment import ids')
replace('from bench import worker','from experiment import worker')
replace('requests=reqs,issuer_key=', 'requests=reqs,table=table,scenario=scenario,issuer_key=')
replace('e.update(config=cfg,prefill=PREFILL,repeats=REPEATS)','e.update(config=cfg,scenario=scenario,plan_sha=q.sha(q.canon(frozen)))')
replace("b'protected-economics'","b'protected-adaptive'")
s=s[:s.index('def summary(e):')]+'''def summary(e):
    totals={a:sum(r['elapsed_ns'][a] for r in e['events'])/1e6 for a in ARMS};return dict(scenario=e['scenario'],checks=e['checks'],total_ms=totals,savings_pct={a:100*(1-v/totals['fresh']) for a,v in totals.items()},admissions={a:[dict(index=r['index'],event=j+1,observation=sum(x['index']==r['index'] for x in e['events'][:j+1])) for j,r in enumerate(e['events']) if r['actions'][a]=='put'] for a in ARMS[1:]},bytes={a:v['bytes'] for a,v in e['states'].items()})
if __name__=='__main__':run(pathlib.Path(sys.argv[1]),sys.argv[2])
'''
(P/'experiment.py').write_text(s)
