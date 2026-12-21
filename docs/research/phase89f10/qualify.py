"""Qualify separate processes, key lifecycle and serialized admission races."""
import concurrent.futures as cf, json, pathlib, sqlite3, subprocess, sys, tempfile, time, zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from certificates import public_bytes
from ingest import canon, request_id, sha
from lifecycle import ADMIN
P=pathlib.Path(__file__).resolve().parent
archive=pathlib.Path(sys.argv[1]).resolve(); checks=0

def check(v):
    global checks
    if not v: raise AssertionError('check '+str(checks+1))
    checks+=1

def issue():
    return json.loads(subprocess.check_output([sys.executable,str(P/'issuer.py'),str(archive)],timeout=30))

def pk(k): return public_bytes(k.public_key()).hex()

class Client:
    def __init__(self,db,config):
        self.p=subprocess.Popen([sys.executable,str(P/'receiver.py'),str(db),str(config)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    def call(self,x):
        self.p.stdin.write(json.dumps(x,separators=(',',':'))+'\n');self.p.stdin.flush()
        line=self.p.stdout.readline()
        if not line:raise RuntimeError('receiver exited')
        return json.loads(line)
    def close(self):
        self.p.stdin.close();self.p.stdout.close();check(self.p.wait(timeout=10)==0)
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

def ok(c,x,result=None):
    r=c.call(x);check(r['ok'] and (result is None or r['result']==result));return r['result']

def deny(c,x):check(c.call(x)=={'ok':False,'error':'rejected'})

def accept(cert):return dict(op='accept',**cert)
def decide(x):return dict(op='decide',request=x['request'],scale=x['scale'],hits=x['hits'])
def payload(cert):return json.loads(cert['payload'])

start=time.perf_counter();a,b=issue(),issue();issuer_ms=(time.perf_counter()-start)*1000
check(a['scope']==b['scope'] and a['table']==b['table']);check(a['public']!=b['public']);check(len(a['certificates'])==len(b['certificates'])==6)
check(all(a['certificates'][i]['payload']==b['certificates'][i]['payload'] for i in a['certificates']))
root=Ed25519PrivateKey.generate();wrong=Ed25519PrivateKey.generate();third=pk(Ed25519PrivateKey.generate())
config=dict(scope=a['scope'],table=a['table'],root=pk(root),initial=a['public']);first=next(iter(a['certificates']));x=payload(a['certificates'][first]);pin=x['config']

def control(seq,previous,action,new,key=root,**override):
    z=dict(version=1,scope=a['scope'],config=pin,sequence=seq,previous=previous,action=action,new=new);z.update(override)
    raw=canon(z);return dict(op='control',payload=raw.decode(),signature=key.sign(ADMIN+raw).hex())

with zipfile.ZipFile(archive) as z:trials=json.loads(z.read('trials.json'))
with tempfile.TemporaryDirectory() as td:
    p=pathlib.Path(td);conf=p/'config.json';conf.write_text(json.dumps(config));db=p/'main.db';seen=0
    with Client(db,conf) as c:
        check(ok(c,{'op':'status'})['active']==a['public']);deny(c,accept(a['certificates'][first]));deny(c,{'op':'observe','request':x['request'],'fresh':100,'reuse':1,'evidence':'0'*64});deny(c,{'op':'status','extra':True})
        deny(c,control(1,a['public'],'rotate',b['public'],key=wrong));deny(c,control(2,a['public'],'rotate',b['public']));deny(c,control(1,None,'rotate',b['public']));deny(c,control(1,a['public'],'rotate',b['public'],scope='0'*64));deny(c,control(1,a['public'],'rotate',config['root']))
        for i,t in enumerate(trials):
            expected=t['arms']['explore'];idx=str(i);ok(c,dict(op='decide',request=request_id(i),scale=t['scale'],hits=expected['hits']),expected['plan'])
            if idx in a['certificates']:
                if seen==3:
                    cmd=control(1,a['public'],'rotate',b['public']);ok(c,cmd,'accepted');deny(c,cmd);deny(c,control(2,b['public'],'rotate',a['public']))
                deny(c,accept((b if seen<3 else a)['certificates'][idx]));ok(c,accept((a if seen<3 else b)['certificates'][idx]),'accepted');deny(c,accept((a if seen<3 else b)['certificates'][idx]));seen+=1
            check(sum(ok(c,{'op':'status'})['budget'].values())==expected['budget_spent'])
        check(seen==6);ok(c,control(2,b['public'],'revoke',None),'accepted');s=ok(c,{'op':'status'});check(s['active'] is None and s['budget']=={'observed':6});check(len(s['audit'])==8)
    with Client(db,conf) as c:
        check(ok(c,{'op':'status'})==s);deny(c,accept(b['certificates'][first]));deny(c,control(3,None,'rotate',b['public']));deny(c,control(3,None,'rotate',a['public']));deny(c,control(3,None,'revoke',None));ok(c,control(3,None,'rotate',third),'accepted');check(ok(c,{'op':'status'})['active']==third)
    with sqlite3.connect(db) as d:
        check(d.execute('pragma integrity_check').fetchone()==('ok',));check(d.execute('select count(*) from probes where state="observed"').fetchone()==(6,));check(d.execute('select count(*) from issuers').fetchone()==(3,))
    bad=p/'bad.json';bad.write_text(json.dumps({**config,'root':pk(wrong)}));q=subprocess.run([sys.executable,str(P/'receiver.py'),str(db),str(bad)],input='',text=True,capture_output=True,timeout=10);check(q.returncode!=0)
    # Competing independent receivers share a database. Audit order determines legal outcome.
    races=[]
    for i in range(12):
        rdb=p/f'race{i}.db';cmd=control(1,a['public'],'revoke',None)
        with Client(rdb,conf) as c, Client(rdb,conf) as d:
            ok(c,decide(x),'probe');ok(d,{'op':'status'});start=time.perf_counter_ns()
            with cf.ThreadPoolExecutor(2) as pool:
                if i%2: f=pool.submit(c.call,accept(a['certificates'][first]));g=pool.submit(d.call,cmd)
                else: g=pool.submit(d.call,cmd);f=pool.submit(c.call,accept(a['certificates'][first]))
                accepted=f.result(timeout=15)['ok'];check(g.result(timeout=15)['ok'])
            state=ok(c,{'op':'status'});check(state['sequence']==1 and state['active'] is None)
            check([v[1] for v in state['audit']]==(['accept','revoke'] if accepted else ['revoke']));check(state['budget']==({'observed':1} if accepted else {'pending':1}));deny(c,accept(a['certificates'][first]));races.append(dict(accepted_before_revoke=accepted,elapsed_ms=(time.perf_counter_ns()-start)/1e6,audit=state['audit']))
    # Explicit post-revoke pending observation (not a duplicate) must reject.
    with Client(p/'pending.db',conf) as c:
        ok(c,decide(x),'probe');ok(c,control(1,a['public'],'revoke',None),'accepted');deny(c,accept(a['certificates'][first]));check(ok(c,{'op':'status'})['budget']=={'pending':1})
    # Overlong frame terminates the channel without performing a command.
    q=subprocess.run([sys.executable,str(P/'receiver.py'),str(p/'frame.db'),str(conf)],input='x'*8193+'\n',text=True,capture_output=True,timeout=10);check(q.returncode==0 and json.loads(q.stdout)=={'ok':False,'error':'frame'})
    # Store public evidence only; never serialize private keys.
    out=dict(checks=checks,issuer_processes=2,issuer_ms=issuer_ms,historical_decisions=len(trials),observations=seen,race_count=len(races),accepted_before_revoke=sum(r['accepted_before_revoke'] for r in races),revoked_before_accept=sum(not r['accepted_before_revoke'] for r in races),races=races,final_state=s,root_public=config['root'],issuer_a=a['public'],issuer_b=b['public'],summary=a['summary'])
    (P/'results.json').write_text(json.dumps(out,indent=2));(P/'public_evidence.json').write_text(json.dumps(dict(config=config,issuers=[a,b],controls=[control(1,a['public'],'rotate',b['public']),control(2,b['public'],'revoke',None),control(3,None,'rotate',third)]),indent=2))
    print(json.dumps({k:v for k,v in out.items() if k not in ('races','final_state')},indent=2))
