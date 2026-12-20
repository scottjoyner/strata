import sys,pathlib,json,random,time,statistics,importlib.util,hashlib
from policy import certificate,possible
P=pathlib.Path(__file__).resolve().parent; BASE=pathlib.Path(sys.argv[1]).resolve(); CAL=pathlib.Path(sys.argv[2]); rng=random.Random(890603)
spec=importlib.util.spec_from_file_location('baseline',BASE/'benchmark.py');b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
assert b.sha(pathlib.Path(sys.executable).resolve().read_bytes())==json.loads((b.F/'context.json').read_text())['executable_sha256']
old=json.loads(CAL.read_text()); samples={}
for t in old:
 if t['stage']=='cal':
  h=sum(r['reused'] for r in t['arms']['stream_lazy']['rows']); samples.setdefault((t['scale'],h),[]).append((t['arms']['fresh']['charged_ms'],t['arms']['stream_lazy']['charged_ms']))
table={k:(min(x[0] for x in v),max(x[1] for x in v)) for k,v in samples.items()}; median={k:(statistics.median(x[0] for x in v),statistics.median(x[1] for x in v)) for k,v in samples.items()}
original=b.compute
def repeat(k,raw):
 a=original(k,raw)
 for _ in range(scale-1):
  if original(k,raw)!=a:raise ValueError('repeat drift')
 return a
b.compute=repeat
families={**b.FAMILIES,'novel-24':[1,1,7,7],'novel-36':[0,0,0,15]}
# Capture predicted hits from immutable fixture; no authorization granted by this forecast.
def forecast(masks):
 idx=b.read_index();return sum(b.sha((b.W/f'case{m}'/'inputs'/f).read_bytes())==idx[f,o]['descriptor']['input_sha256'] for m in masks for f,o in b.KEYS)
configs=[(s,f,i) for s in (1,16,64,32,128) for f in families for i in range(2)];rng.shuffle(configs);trials=[]
for scale,f,i in configs:
 masks=families[f];d=P/'scratch'/f'{scale}-{f}-{i}';d.mkdir(parents=True,exist_ok=False);arms=['fresh','stream_lazy','point','envelope'];rng.shuffle(arms);results={}
 for arm in arms:
  t=time.perf_counter_ns();choice=arm;cert=None;h=None
  if arm=='envelope':
   if possible(scale,table):h=forecast(masks);cert=certificate(scale,h,table)
   else:cert=dict(choice='fresh',reason='class-bypass')
   choice=cert['choice']
  elif arm=='point':
   choice='fresh'
   if any(s==scale and h0 and r<=.85*f0 for (s,h0),(f0,r) in median.items()):
    h=forecast(masks);c=median.get((scale,h));choice='stream_lazy' if h and c and c[1]<=.85*c[0] else 'fresh'
  r=b.run(choice,masks,d/(arm+'.sqlite'));r.update(charged_ms=(time.perf_counter_ns()-t)/1e6,chosen=choice,predicted_hits=h,certificate=cert);results[arm]=r
 for a in arms:assert [r['outputs'] for r in results[a]['rows']]==[r['outputs'] for r in results['fresh']['rows']]
 trials.append(dict(scale=scale,family=f,rep=i,masks=masks,order=arms,arms=results));(P/'trials.json').write_text(json.dumps(trials));print(scale,f,i,[(a,round(v['charged_ms'],2),v['chosen']) for a,v in results.items()],flush=True)
