import concurrent.futures as cf, hashlib, json, pathlib, sqlite3, subprocess, sys, tempfile, time
from ledger import Ledger
P=pathlib.Path(__file__).resolve().parent
H=lambda x:hashlib.sha256(str(x).encode()).hexdigest()
S=H('phase89f5-research'); n=0

def check(v):
 global n
 assert v; n+=1

def reject(fn):
 try:fn()
 except (ValueError,sqlite3.IntegrityError):check(True)
 else:raise AssertionError('expected rejection')

def race(args):
 p,i,kind=args
 a=Ledger(p,S,{},8)
 return a.decide(H(i),128,48 if kind=='cell' else 24+i%25)

if __name__=='__main__':
 with tempfile.TemporaryDirectory() as tmp:
  p=pathlib.Path(tmp)/'ledger.db'; a=Ledger(p,S,{},2)
  check(a.decide(H(0),32,48)=='fresh');check(a.decide(H(0),128,True)=='fresh')
  check(a.decide(H(1),128,48)=='probe');reject(lambda:a.decide(H(1),128,48))
  reject(lambda:a.observe(H(1),float('nan'),1,H('e1')))
  check(Ledger(p,S,{},2).status()=={'pending':1})
  reject(lambda:Ledger(p,S,{},3));reject(lambda:Ledger(p,H('other'),{},2));reject(lambda:Ledger(p,S,{(128,48):(100,20)},2))
  a.observe(H(1),100,20,H('e1'));reject(lambda:a.observe(H(1),100,20,H('e1')))
  check(a.decide(H(2),128,48)=='probe');reject(lambda:a.observe(H(2),110,21,H('e1')))
  a.observe(H(2),110,21,H('e2'));check(Ledger(p,S,{},2).decide(H(3),128,48)=='reuse')
  check(a.decide(H(4),128,36)=='fresh');check(a.status()=={'observed':2});reject(lambda:a.fail(H(1)))
  p2=pathlib.Path(tmp)/'crash.db';a=Ledger(p2,S,{},1)
  code='from ledger import Ledger; import os,sys; a=Ledger(sys.argv[1],sys.argv[2],{},1); assert a.decide(sys.argv[3],128,48)=="probe"; os._exit(17)'
  check(subprocess.run([sys.executable,'-c',code,str(p2),S,H('crash')],cwd=P).returncode==17)
  a=Ledger(p2,S,{},1);check(a.status()=={'pending':1});check(a.decide(H('new'),128,48)=='fresh');a.fail(H('crash'));check(a.status()=={'failed':1});reject(lambda:a.observe(H('crash'),1,1,H('late')))
  for kind,expected in [('cell',2),('global',8)]:
   p3=str(pathlib.Path(tmp)/(kind+'.db'));Ledger(p3,S,{},8)
   with cf.ProcessPoolExecutor(max_workers=8) as pool:out=list(pool.map(race,[(p3,i,kind) for i in range(32)]))
   check(out.count('probe')==expected);check(out.count('fresh')==32-expected);check(Ledger(p3,S,{},8).status()=={'pending':expected})
   print(kind, 'race:',out.count('probe'),'reserved / 32')
  # Rehydrate a new object for every historical decision; timings are archived, not newly measured native work.
  base=pathlib.Path(sys.argv[1]);samples={}
  for t in json.loads((base/'calibration_trials.json').read_text()):
   if t['stage']=='cal':
    h=sum(r['reused'] for r in t['arms']['stream_lazy']['rows']);samples.setdefault((t['scale'],h),[]).append((t['arms']['fresh']['charged_ms'],t['arms']['stream_lazy']['charged_ms']))
  table={k:(min(x[0] for x in v),max(x[1] for x in v)) for k,v in samples.items()};p4=pathlib.Path(tmp)/'replay.db'; elapsed=[]; probes=0; decisions=[]
  for i,t in enumerate(json.loads((base/'trials.json').read_text())):
   a=t['arms']['explore']; h=sum(r['reused'] for r in t['arms']['stream_lazy']['rows']) if t['scale']>=64 else 0
   start=time.perf_counter_ns();l=Ledger(p4,S,table); action=l.decide(H(i),t['scale'],h); elapsed.append((time.perf_counter_ns()-start)/1e6)
   check(action==a['plan']);decisions.append(action)
   if action=='probe':
    evidence=hashlib.sha256(json.dumps(a['shadow'],sort_keys=True).encode()).hexdigest();l.observe(H(i),a['primary_ms'],a['shadow']['charged_ms'],evidence);probes+=1
   check(sum(l.status().values())==a['budget_spent'])
  check(probes==6);check(decisions.count('reuse')==9);check(Ledger(p4,S,table).status()=={'observed':6})
  with sqlite3.connect(p4) as d:check(d.execute('pragma integrity_check').fetchone()==('ok',));check(d.execute('select count(distinct evidence) from probes').fetchone()==(6,))
  print('archived decisions:',len(decisions),'matched; restart/reopen each decision; probes',probes,'reuse',decisions.count('reuse'))
  print('ledger open+decision total ms',round(sum(elapsed),3),'median ms',round(sorted(elapsed)[len(elapsed)//2],3))
 print(n,'checks PASS')
