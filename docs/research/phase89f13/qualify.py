"""Replay pinned archived observations with fresh research root keys."""
import hashlib,json,pathlib,sqlite3,tempfile,zipfile,sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from certificates import public_bytes
from lifecycle import Lifecycle,ADMIN
from quarantine import Quarantine,QUARANTINE
from ingest import canon,request_id,sha
P=pathlib.Path(sys.argv[1]);E=json.loads((P/'public_evidence.json').read_text());A,B=E['issuers'];cfg=E['config'];table={tuple(r[:2]):tuple(r[2:]) for r in cfg['table']}
with zipfile.ZipFile(P/'parent89f3.zip') as z:trials=json.loads(z.read('trials.json'))
root=Ed25519PrivateKey.generate();rootpub=public_bytes(root.public_key()).hex();n=0
H=lambda x:sha(str(x).encode())
def check(x):
 global n
 assert x;n+=1

def reject(fn):
 try:fn()
 except (ValueError,InvalidSignature,sqlite3.IntegrityError):check(True)
 else:raise AssertionError('expected rejection')

def openq(p):return Quarantine(p,cfg['scope'],table,rootpub,A['public'])
def control(g,action,new):
 s=g.status();raw=canon(dict(version=1,scope=cfg['scope'],config=g.ledger.config,sequence=s['sequence']+1,previous=s['active'],action=action,new=new));g.control(raw,root.sign(ADMIN+raw))
def qcmd(g,issuer,**kw):
 x=dict(version=1,scope=cfg['scope'],config=g.ledger.config,sequence=g.status()['sequence']+1,issuer=issuer);x.update(kw);raw=canon(x);return raw,root.sign(QUARANTINE+raw)
def accept(g,c):g.accept(c['payload'].encode(),bytes.fromhex(c['signature']))
def custody(p):
 with sqlite3.connect(p) as d:
  check(d.execute('pragma integrity_check').fetchone()==('ok',))
  return (d.execute('select * from probes order by id').fetchall(),d.execute('select * from provenance order by request').fetchall())
def choices(g):return [g.decide(H('query'+str(h)),128,h) for h in (24,36,48)]

out=[]
with tempfile.TemporaryDirectory() as td:
 p=pathlib.Path(td)
 for name,split in [('historical',3),('selective',4)]:
  db=p/(name+'.db');g=openq(db);seen=0
  for i,t in enumerate(trials):
   x=t['arms']['explore'];check(g.decide(request_id(i),t['scale'],x['hits'])==x['plan'])
   if str(i) in A['certificates']:
    if seen==split:control(g,'rotate',B['public'])
    c=(A if seen<split else B)['certificates'][str(i)];accept(g,c);seen+=1
   check(sum(g.status()['budget'].values())==x['budget_spent'])
  check(seen==6);check(choices(g)==['reuse']*3);before=custody(db);check(len(before[1])==6)
  # Verify stored bytes against original signatures and issuer assignment.
  for req,issuer,raw,sig in before[1]:
   idx=str(json.loads(raw)['index']);c=(A if issuer==A['public'] else B)['certificates'][idx]
   check((raw,sig)==(c['payload'].encode(),bytes.fromhex(c['signature'])))
  s=g.status();reject(lambda:g.quarantine(*qcmd(g,'0'*64)));reject(lambda:g.quarantine(*qcmd(g,A['public'],scope='0'*64)));reject(lambda:g.quarantine(*qcmd(g,A['public'],sequence=1)));raw,sig=qcmd(g,A['public']);reject(lambda:g.quarantine(raw,b'\0'*64));check(g.status()==s)
  g.quarantine(raw,sig);reject(lambda:g.quarantine(raw,sig));reject(lambda:g.quarantine(*qcmd(g,A['public'])));check(g.status()['active']==B['public']);check(custody(db)==before)
  g=openq(db);expected=['fresh']*3;check(choices(g)==expected);check(g.eligibility()['excluded']==split);check(g.status()['budget']=={'observed':6})
  g.quarantine(*qcmd(g,B['public']));check(g.status()['active'] is None);check(g.eligibility()['excluded']==6);check(custody(db)==before);check(choices(g)==expected);check(g.status()['budget']=={'observed':6});reject(lambda:control(g,'rotate',A['public']))
  out.append(dict(scenario=name,quarantined_first=split,eligible_after_first=0,excluded_final=6,budget=6))
 # Selective case: quarantine the second issuer (only 2 observations) first.
 db=p/'preserve.db';g=openq(db);seen=0
 for i,t in enumerate(trials):
  x=t['arms']['explore'];check(g.decide(request_id(i),t['scale'],x['hits'])==x['plan'])
  if str(i) in A['certificates']:
   if seen==4:control(g,'rotate',B['public'])
   accept(g,(A if seen<4 else B)['certificates'][str(i)]);seen+=1
 before=custody(db);g.quarantine(*qcmd(g,B['public']));check(choices(g)==['reuse','fresh','fresh']);check(g.eligibility()['learned']==[[128,24]]);check(g.status()['active'] is None);check(custody(db)==before);check(g.status()['budget']=={'observed':6});out.append(dict(scenario='preserve',quarantined_first=2,eligible_after_first=1,budget=6))
 # Active key quarantine must also reject a valid pending certificate.
 db=p/'pending.db';g=openq(db);i=next(iter(A['certificates']));c=A['certificates'][i];x=json.loads(c['payload']);check(g.decide(x['request'],x['scale'],x['hits'])=='probe');g.quarantine(*qcmd(g,A['public']));reject(lambda:accept(g,c));check(g.status()['budget']=={'pending':1});check(g.status()['active'] is None)
 # Refuse unproven migration of an existing observed legacy database.
 db=p/'legacy.db';g=Lifecycle(db,cfg['scope'],table,rootpub,A['public']);check(g.decide(x['request'],x['scale'],x['hits'])=='probe');accept(g,c);reject(lambda:openq(db))
 print(json.dumps(dict(checks=n,scenarios=out,historical_decisions=120,observations=18,retained_budget=True,legacy_migration_rejected=True),indent=2))
