"""Matched native session-horizon experiment. Frozen fixture; no authority changes."""
import importlib.util, json, pathlib, random, sys, time, statistics
P=pathlib.Path(__file__).resolve().parent
BASE=P/'run'
spec=importlib.util.spec_from_file_location('baseline',BASE/'benchmark.py');b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
assert b.sha(pathlib.Path(sys.executable).resolve().read_bytes())==json.loads((b.F/'context.json').read_text())['executable_sha256']
original=b.compute
scale=1
def repeat(k,raw):
    a=original(k,raw)
    for _ in range(scale-1):
        if original(k,raw)!=a:raise ValueError('repeat drift')
    return a
b.compute=repeat
rng=random.Random(890605)
configs=[(1,h,f,i) for h in (1,4,16,32) for f in b.FAMILIES for i in range(2)] + [(64,h,f,0) for h in (4,16) for f in b.FAMILIES]
rng.shuffle(configs)
trials=[]
for scale,h,f,i in configs:
    masks=b.FAMILIES[f]*h;d=P/'scratch'/f'{scale}-{h}-{f}-{i}';d.mkdir(parents=True,exist_ok=False)
    order=['fresh','segmented','persistent'];rng.shuffle(order);arms={}
    for a in order:
        start=time.perf_counter_ns();sessions=[]
        # Fresh has no session. Segmented lazy opens at most once per four-batch cohort.
        groups=[masks[j:j+4] for j in range(0,len(masks),4)] if a=='segmented' else [masks]
        for j,group in enumerate(groups):
            db=d/f'{a}-{j}.sqlite';r=b.run('fresh' if a=='fresh' else 'stream_lazy',group,db);r['db']=str(db.relative_to(P));sessions.append(r)
        arms[a]={'charged_ms':(time.perf_counter_ns()-start)/1e6,'sessions':sessions}
    rows=lambda a:[r for s in arms[a]['sessions'] for r in s['rows']]
    assert [r['outputs'] for r in rows('fresh')]==[r['outputs'] for r in rows('segmented')]==[r['outputs'] for r in rows('persistent')]
    assert [r['reused'] for r in rows('segmented')]==[r['reused'] for r in rows('persistent')]
    trials.append(dict(scale=scale,horizon=h,family=f,rep=i,order=order,arms=arms))
    (P/'trials.json').write_text(json.dumps(trials,separators=(',',':')))
    print(scale,h,f,i,[(a,round(arms[a]['charged_ms'],2)) for a in order],flush=True)

def agg(ts,a):
    aa=[t['arms'][a] for t in ts];ss=[s for v in aa for s in v['sessions']];rr=[r for s in ss for r in s['rows']]
    return dict(ms=sum(v['charged_ms'] for v in aa),starts=sum(s['revoked'] for s in ss),queries=sum(r['query'] for r in rr),reused=sum(r['reused'] for r in rr),startup_ms=sum(s['startup_ms'] for s in ss),teardown_ms=sum(s['teardown_ms'] for s in ss),requests=len(rr)*12)
summary={'cohorts':len(trials),'cells':[]}
for sc in (1,64):
    ts=[t for t in trials if t['scale']==sc]
    summary[str(sc)]={a:agg(ts,a) for a in ('fresh','segmented','persistent')}
    for h in sorted({t['horizon'] for t in ts}):
        for f in b.FAMILIES:
            group=[t for t in ts if t['horizon']==h and t['family']==f]
            summary['cells'].append(dict(scale=sc,horizon=h,family=f,**{a:agg(group,a) for a in ('fresh','segmented','persistent')}))
    summary[str(sc)]['paired_median_pct']=statistics.median(100*(1-t['arms']['persistent']['charged_ms']/t['arms']['segmented']['charged_ms']) for t in ts)
(P/'summary.json').write_text(json.dumps(summary,indent=2))
