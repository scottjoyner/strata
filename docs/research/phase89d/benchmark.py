"""Phase 89D matched benchmark. Isolated synthetic research only."""
import hashlib, importlib.util, json, pathlib, random, sqlite3, statistics, subprocess, sys, tempfile, time
P=pathlib.Path(__file__).resolve().parent
W=P/'work'/'phase80'; F=W/'parent'/'v4'
FILES=['graph.py','run.py','test_graph.py','trace_adapter.py']; OPS=['import_inventory','definition_inventory','literal_sha256_lines']; KEYS=[(f,o) for f in FILES for o in OPS]
FAMILIES={'full-hit':[0,0,0,0],'complete-miss':[15,15,15,15],'mixed':[0,1,7,15]}
ARMS=['fresh','eager','lazy']; N=12
PIN=json.loads((W.parent/'enrollment.json').read_text())['library_pin']
OLD=['d39dd14f17199bad074e1729481e6537a5f80b8612421d3fe810704a46ac8688','8af0875dfca9100dcfe73d26fbc73ebee037d2b28a8caad3950096199409ce69','6c21c9022190437851af7687bcf3ab26816f75255a01e83fcb2ee8808ca3e930']
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def load(name):
 s=importlib.util.spec_from_file_location(name,F/(name+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A,B=load('worker'),load('verifier')
def check(x,msg):
 if not x:raise ValueError(msg)
def compute(k,raw):
 a=A.compute(k[1],raw[k[0]]);b=B.compute(k[1],raw[k[0]]);check(a==b,'independent comparison');return a
def read_index():
 data=json.loads((F/'bundle-12-shared.json').read_bytes());out={}
 for item in data['records']:
  r=item['receipt'];d=r['descriptor'];check(sha(canon(d))==r['operation_id'] and sha(canon(r['output']))==r['output_sha256'],'record pin');out[d['input_name'],d['operation']]=r
 check(set(out)==set(KEYS),'index scope');return out
def run(arm,masks,db):
 t=time.perf_counter_ns();p=None;idx=read_index() if arm!='fresh' else None;rows=[];revoked=False;startup=0;teardown=0
 def start():
  nonlocal p,startup
  s=time.perf_counter_ns();p=subprocess.Popen([str(W/'economic'),str(db),PIN,str(pathlib.Path(sys.executable).resolve())],cwd=W,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1);check(p.stdout.readline().strip()=='READY','gate startup');startup=(time.perf_counter_ns()-s)/1e6
 try:
  if arm=='eager':start()
  for mask in masks:
   s=time.perf_counter_ns();raw={f:(W/f'case{mask}'/'inputs'/f).read_bytes() for f in FILES};check(all(len(x)<=65536 for x in raw.values()),'source cap');pins={f:sha(b) for f,b in raw.items()};out={};hits=0;queried=False;digest=None;payload=None
   predicted=sum(pins[f]==idx[f,o]['descriptor']['input_sha256'] for f,o in KEYS) if idx else 0
   if arm=='eager' or (arm=='lazy' and predicted):
    if p is None:start()
    p.stdin.write(str(mask)+'\n');p.stdin.flush();line=p.stdout.readline().rstrip('\n');rid,epoch,rev,gen,digest,payload=line.split('\t',5);z=json.loads(payload)
    check(int(epoch)==1 and int(rev)==3 and int(gen)==0 and z['snapshot']==PIN and z['mode']=='captured-current' and z['production_authorized'] is False,'policy binding')
    check(digest==sha(b'phase89b-gate-v1\0'+canon(rid)+b':'+epoch.encode()+b':'+rev.encode()+b':'+gen.encode()+b':'+sha(payload.encode()).encode()),'digest binding')
    check(set(z['records'])=={v['operation_id'] for v in idx.values()},'operation coverage');queried=True
    for k in KEYS:
     r=idx[k];v=z['records'][r['operation_id']];match=pins[k[0]]==r['descriptor']['input_sha256'];check((v is not None)==match,'eligibility');
     if match:check(v==r['output'],'signed output binding');out[k]=v;hits+=1
    check(hits==predicted==z['eligible'],'eligible count')
   for k in KEYS:
    if k not in out:out[k]=compute(k,raw)
   rows.append(dict(mask=mask,reused=hits,computed=12-hits,query=queried,digest=digest,payload=payload,outputs=[sha(canon(out[k])) for k in KEYS],batch_ms=(time.perf_counter_ns()-s)/1e6))
  if p:
   s=time.perf_counter_ns();p.stdin.write('STOP\n');p.stdin.flush();check(p.stdout.readline().strip()=='REVOKED','revoke');check(p.wait(timeout=10)==0,'exit');p.stdin.close();p.stdout.close();revoked=True;teardown=(time.perf_counter_ns()-s)/1e6
  elapsed=(time.perf_counter_ns()-t)/1e6
 finally:
  if p and p.poll() is None:p.kill();p.wait()
 if p:
  with sqlite3.connect(db) as d:
   check(set(r[0] for r in d.execute('select pin from denied'))==set(OLD+[PIN]),'durable denial');check(d.execute('select revision from policy').fetchone()==(4,),'final revision');check(d.execute('pragma integrity_check').fetchone()==('ok',),'db integrity')
 return dict(ms=elapsed,startup_ms=startup,teardown_ms=teardown,revoked=revoked,rows=rows)
def main():
 rng=random.Random(892026);trials=[]
 for i in range(N):
  families=list(FAMILIES);rng.shuffle(families)
  for family in families:
   order=ARMS.copy();rng.shuffle(order);arms={}
   with tempfile.TemporaryDirectory(prefix='phase89d-') as d:
    for arm in order:arms[arm]=run(arm,FAMILIES[family],pathlib.Path(d)/(arm+'.sqlite'))
   for a,b,c in zip(*(arms[k]['rows'] for k in ARMS)):
    check(a['outputs']==b['outputs']==c['outputs'],'paired outputs');check(b['reused']==c['reused'],'paired reuse')
   trials.append(dict(round=i,family=family,order=order,arms=arms))
 def aggregate(ts,arm):
  aa=[t['arms'][arm] for t in ts];rr=[r for a in aa for r in a['rows']];return dict(ms=sum(a['ms'] for a in aa),median_ms=statistics.median(a['ms'] for a in aa),reused=sum(r['reused'] for r in rr),computed=sum(r['computed'] for r in rr),queries=sum(r['query'] for r in rr),gate_starts=sum(a['revoked'] for a in aa),startup_ms=sum(a['startup_ms'] for a in aa),teardown_ms=sum(a['teardown_ms'] for a in aa))
 def improvement(ts,arm):return [100*(1-t['arms'][arm]['ms']/t['arms']['fresh']['ms']) for t in ts]
 boot=random.Random(892027);economics={}
 for arm in ['eager','lazy']:
  vals=improvement(trials,arm);bs=[]
  for _ in range(5000):
   sample=[]
   for fam in FAMILIES:
    v=improvement([t for t in trials if t['family']==fam],arm);sample+=boot.choices(v,k=len(v))
   bs.append(statistics.median(sample))
  bs.sort();groups={f:statistics.median(improvement([t for t in trials if t['family']==f],arm)) for f in FAMILIES};median=statistics.median(vals);ci=[bs[125],bs[4874]]
  economics[arm]=dict(paired_median_improvement_pct=median,bootstrap_95=ci,cohort_median_pct=groups,promotion='PASS' if median>=5 and ci[0]>0 and min(groups.values())>=-5 else 'HOLD')
 summary=dict(phase='89D',cohorts=len(trials),batches_per_arm=len(trials)*4,output_comparisons=2*len(trials)*4*12,aggregate={a:aggregate(trials,a) for a in ARMS},families={f:{a:aggregate([t for t in trials if t['family']==f],a) for a in ARMS} for f in FAMILIES},economics=economics,enrollment_seconds=float((P/'enrollment_seconds.txt').read_text()),llm_calls=0,production_authorized=False)
 for a in ['eager','lazy']:
  if summary['aggregate'][a]['ms']>min(v['ms'] for v in summary['aggregate'].values()):economics[a]['promotion']='HOLD'
 (P/'trials.json').write_text(json.dumps(trials,indent=2)+'\n');(P/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
