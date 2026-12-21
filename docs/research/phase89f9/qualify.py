import json,pathlib,sqlite3,sys,tempfile,time,statistics
from cryptography.exceptions import InvalidSignature
from certificates import *
from ingest import ingest

archive=pathlib.Path(sys.argv[1]);key=Ed25519PrivateKey.generate();pub=public_bytes(key.public_key());wrong=Ed25519PrivateKey.generate()
t=time.perf_counter_ns();scope,table,trials,certs,summary=issue(archive,key);issue_ms=(time.perf_counter_ns()-t)/1e6
print(summary,flush=True)
checks=0

def check(v):
    global checks
    require(v,'control');checks+=1

def reject(fn):
    try:fn()
    except (ValueError,InvalidSignature,sqlite3.IntegrityError):check(True)
    else:raise RuntimeError('expected rejection')

def sign(x):
    p=canon(x);return p,key.sign(DOMAIN+p)

with tempfile.TemporaryDirectory() as tmp:
    p=pathlib.Path(tmp);a=Receiver(p/'control.db',scope,table,pub);i=next(iter(certs));raw,sig=certs[i];x=json.loads(raw)
    reject(lambda:a.accept(raw,sig));check(a.decide(x['request'],x['scale'],x['hits'])=='probe')
    reject(lambda:a.accept(raw,wrong.sign(DOMAIN+raw)))
    reject(lambda:a.accept(raw+b' ',sig));reject(lambda:a.accept(b'x'*2049,sig));reject(lambda:a.accept(raw,sig[:-1]))
    for k,v in [('scope','0'*64),('config','0'*64),('library','0'*64),('archive','0'*64),('request','0'*64),('kind','live'),('version',True),('index',True),('scale',x['scale']+1),('hits',48 if x['hits']!=48 else 36),('fresh_ms',-1),('reuse_ms',0),('evidence','bad')]:
        reject(lambda:a.accept(*sign({**x,k:v})))
    reject(lambda:a.accept(*sign({**x,'extra':1})))
    noncanonical=b' '+raw;reject(lambda:a.accept(noncanonical,key.sign(DOMAIN+noncanonical)))
    reject(lambda:Receiver(p/'control.db',scope,table,public_bytes(wrong.public_key())))
    check(a.status()=={'pending':1});a.accept(raw,sig);reject(lambda:a.accept(raw,sig));check(a.status()=={'observed':1})
    old=Ledger(p/'legacy.db',scope,table);check(old.decide(x['request'],x['scale'],x['hits'])=='probe');reject(lambda:Receiver(p/'legacy.db',scope,table,pub))
    # Replay both actual ingestion paths; both include transaction commits.
    old=Ledger(p/'old.db',scope,table);new=Receiver(p/'new.db',scope,table,pub);old_ms=[];new_ms=[]
    for i,trial in enumerate(trials):
        expected=trial['arms']['explore'];req=request_id(i)
        check(old.decide(req,trial['scale'],expected['hits'])==expected['plan'])
        check(new.decide(req,trial['scale'],expected['hits'])==expected['plan'])
        if i in certs:
            t=time.perf_counter_ns();ingest(old,archive,i);old_ms.append((time.perf_counter_ns()-t)/1e6)
            t=time.perf_counter_ns();new.accept(*certs[i]);new_ms.append((time.perf_counter_ns()-t)/1e6)
        check(old.status()==new.status());check(sum(new.status().values())==expected['budget_spent'])
    check(new.status()=={'observed':6})
    def rows(path):
        with sqlite3.connect(path) as d:
            check(d.execute('pragma integrity_check').fetchone()==('ok',));return d.execute('select * from probes order by id').fetchall()
    check(rows(p/'old.db')==rows(p/'new.db'))
    # Export only public material; never export private key. Receiver pin must be trusted out of band.
    pathlib.Path('certificates.json').write_text(json.dumps({'public_key':pub.hex(),'scope':scope,'certificates':[{ 'payload':v[0].decode(),'signature':v[1].hex()} for v in certs.values()]},indent=2))
    result=dict(checks=checks,issue_ms=issue_ms,legacy_ingestion_ms=old_ms,portable_ingestion_ms=new_ms,payload_bytes=sum(len(v[0])+len(v[1]) for v in certs.values()),public_pin=sha(pub),certificate_count=len(certs))
    pathlib.Path('results.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
