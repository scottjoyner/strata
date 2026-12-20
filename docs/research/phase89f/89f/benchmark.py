"""Native gate cost sensitivity; repetitions simulate redundant dual verification, not novel signed operations."""
import sys,pathlib,json,random,time,statistics,importlib.util
P=pathlib.Path(__file__).resolve().parent
BASE=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else P.parent/'89e4'
spec=importlib.util.spec_from_file_location('baseline',BASE/'benchmark.py');b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
assert b.sha(pathlib.Path(sys.executable).resolve().read_bytes())==json.loads((b.F/'context.json').read_text())['executable_sha256']
original=b.compute; scales=[1,16,64]; rng=random.Random(890601); cal={}; trials=[]
def repeat(k,raw):
 a=original(k,raw)
 for _ in range(scale-1):
  if original(k,raw)!=a:raise ValueError('repeat drift')
 return a
b.compute=repeat
def cohort(stage,s,f,i,arms):
 global scale
 scale=s;masks=b.FAMILIES[f];order=list(arms);rng.shuffle(order);results={};d=P/'scratch'/f'{stage}-{s}-{f}-{i}';d.mkdir(parents=True,exist_ok=False)
 for a in order:
  t=time.perf_counter_ns();chosen=a;pred=None
  if a=='adaptive':
   idx=b.read_index();pred=sum(b.sha((b.W/f'case{m}'/'inputs'/file).read_bytes())==idx[file,o]['descriptor']['input_sha256'] for m in masks for file,o in b.KEYS)
   cf,cr=cal[(s,pred)];chosen='stream_lazy' if pred and cr<=.85*cf else 'fresh'
  r=b.run(chosen,masks,d/(a+'.sqlite'));r['charged_ms']=(time.perf_counter_ns()-t)/1e6;r['chosen']=chosen;r['predicted_hits']=pred;results[a]=r
 for a in arms:
  assert all(x['outputs']==y['outputs'] for x,y in zip(results[a]['rows'],results['fresh']['rows']))
 r=dict(stage=stage,scale=s,family=f,rep=i,order=order,arms=results);trials.append(r);(P/'trials.json').write_text(json.dumps(trials));print(stage,s,f,i,[(a,round(v['charged_ms'],2),v['chosen']) for a,v in results.items()],flush=True);return r
for s in scales:
 for f in b.FAMILIES:
  ts=[cohort('cal',s,f,i,['fresh','stream_lazy']) for i in range(2)];h=sum(r['reused'] for r in ts[0]['arms']['stream_lazy']['rows']);cal[(s,h)]=tuple(statistics.median(t['arms'][a]['charged_ms'] for t in ts) for a in ['fresh','stream_lazy'])
(P/'calibration.json').write_text(json.dumps([dict(scale=s,hits=h,fresh_ms=v[0],reuse_ms=v[1]) for (s,h),v in cal.items()],indent=2))
configs=[(s,f,i) for s in scales for f in b.FAMILIES for i in range(2)];rng.shuffle(configs)
for s,f,i in configs:cohort('test',s,f,i,['fresh','stream_lazy','adaptive'])
held=[t for t in trials if t['stage']=='test'];arms=['fresh','stream_lazy','adaptive'];cells=[]
for s in scales:
 for f in b.FAMILIES:
  ts=[t for t in held if t['scale']==s and t['family']==f];cells.append(dict(scale=s,family=f,**{a:sum(t['arms'][a]['charged_ms'] for t in ts) for a in arms},choice=ts[0]['arms']['adaptive']['chosen']))
summary=dict(cells=cells,heldout_cohorts=len(held),calibration_cohorts=len(trials)-len(held),totals={a:sum(t['arms'][a]['charged_ms'] for t in held) for a in arms},paired_output_checks=sum((len(t['arms'])-1)*48 for t in trials),output_hashes=sum(len(t['arms'])*48 for t in trials),gate_revocations=sum(a['revoked'] for t in trials for a in t['arms'].values()),queries=sum(r['query'] for t in trials for a in t['arms'].values() for r in a['rows']),adaptive_reuse_cohorts=sum(t['arms']['adaptive']['chosen']=='stream_lazy' for t in held))
(P/'summary.json').write_text(json.dumps(summary,indent=2));print(json.dumps(summary,indent=2))
