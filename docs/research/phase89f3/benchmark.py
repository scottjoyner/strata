import sys,pathlib,json,random,time,importlib.util
from explore import Explorer
from envelope import certificate
P=pathlib.Path(__file__).resolve().parent; BASE=pathlib.Path(sys.argv[1]).resolve(); rng=random.Random(890604)
spec=importlib.util.spec_from_file_location('base',BASE/'benchmark.py');b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
assert b.sha(pathlib.Path(sys.executable).resolve().read_bytes())==json.loads((b.F/'context.json').read_text())['executable_sha256']
samples={}
for t in json.loads((P/'calibration_trials.json').read_text()):
 if t['stage']=='cal':
  h=sum(r['reused'] for r in t['arms']['stream_lazy']['rows']);samples.setdefault((t['scale'],h),[]).append((t['arms']['fresh']['charged_ms'],t['arms']['stream_lazy']['charged_ms']))
table={k:(min(x[0] for x in v),max(x[1] for x in v)) for k,v in samples.items()}; agent=Explorer(table)
original=b.compute
def repeat(k,raw):
 a=original(k,raw)
 for _ in range(scale-1):
  if original(k,raw)!=a:raise ValueError('repeat drift')
 return a
b.compute=repeat
families={**b.FAMILIES,'novel-36':[0,0,0,15]}
def forecast(masks):
 idx=b.read_index();return sum(b.sha((b.W/f'case{m}'/'inputs'/f).read_bytes())==idx[f,o]['descriptor']['input_sha256'] for m in masks for f,o in b.KEYS)
trials=[]
for i in range(5):
 configs=[(s,f) for s in (32,128) for f in families];rng.shuffle(configs)
 for scale,f in configs:
  masks=families[f];d=P/'scratch'/f'{scale}-{f}-{i}';d.mkdir(parents=True,exist_ok=False);arms=['fresh','stream_lazy','envelope','explore'];rng.shuffle(arms);results={}
  for arm in arms:
   t=time.perf_counter_ns();choice=arm;plan=None;h=None;shadow=None
   if arm=='envelope':
    choice='fresh' # both scales absent from frozen calibration
   elif arm=='explore':
    h=forecast(masks) if scale>=64 else 0;plan=agent.plan(scale,h);choice='stream_lazy' if plan=='reuse' else 'fresh'
    if plan=='probe':agent.reserve(scale,h)
   s=time.perf_counter_ns();r=b.run(choice,masks,d/(arm+'.sqlite'));primary=(time.perf_counter_ns()-s)/1e6
   if plan=='probe':
    s=time.perf_counter_ns();shadow=b.run('stream_lazy',masks,d/'shadow.sqlite');shadow['charged_ms']=(time.perf_counter_ns()-s)/1e6
    assert [q['outputs'] for q in shadow['rows']]==[q['outputs'] for q in r['rows']]
    agent.observe(scale,h,primary,shadow['charged_ms'])
   r.update(charged_ms=(time.perf_counter_ns()-t)/1e6,primary_ms=primary,chosen=choice,plan=plan,hits=h,shadow=shadow,budget_spent=agent.spent if arm=='explore' else None);results[arm]=r
  for a in arms:assert [r['outputs'] for r in results[a]['rows']]==[r['outputs'] for r in results['fresh']['rows']]
  trials.append(dict(scale=scale,family=f,rep=i,masks=masks,order=arms,arms=results));(P/'trials.json').write_text(json.dumps(trials));print(i,scale,f,[(a,round(v['charged_ms'],2),v['plan']) for a,v in results.items()],flush=True)
