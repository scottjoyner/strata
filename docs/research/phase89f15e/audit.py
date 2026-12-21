"""Reconstruct causal routes and protected archive commitments in read-only mode."""
import json,pathlib,sqlite3,sys
import policy as m,checkpoint as c,protected_live as p,qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from live import proof
D=pathlib.Path(sys.argv[1]);pin=sys.argv[2];obj=json.loads((D/'evidence.json').read_text());raw=obj['payload'].encode();assert len(raw)<262144
Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(obj['signature']),q.D+b'protected-adaptive\0'+raw);e=json.loads(raw);assert raw==q.canon(e);cfg=e['config'];assert cfg['root']==pin and (cfg['max_entries'],cfg['max_bytes'])==m.LIMIT
T=m.calibration();m.controls(T);plan=dict(table=T,keys=m.KEYS,limits=m.LIMIT,parent=m.PIN);assert q.canon(plan)==(D/'plan.json').read_bytes() and q.sha(q.canon(plan))==e['plan_sha']
seq=m.trace(e['scenario']);assert len(seq)==len(e['events']) and e['checks']==4*len(seq);pol={a:m.Policy(a,T) for a in m.ARMS};want={a:[] for a in m.ARMS[1:]};expected={key:q.oracle(q.graph(key[0]),key[1]) for key in m.KEYS};assert e['outputs']==[q.sha(expected[k]) for k in m.KEYS]
for i,row in zip(seq,e['events']):
    assert i==row['index'] and row['actions']=={a:pol[a].step(i) for a in m.ARMS};assert set(row['elapsed_ns'])==set(m.ARMS) and all(type(t) is int and t>0 for t in row['elapsed_ns'].values())
    for a in want:
        if row['actions'][a]=='put':want[a].append(m.KEYS[i])
count=0
for arm in want:
    with sqlite3.connect((D/f'{arm}-witness.db').resolve().as_uri()+'?mode=ro',uri=True) as d,sqlite3.connect((D/f'{arm}-receiver.db').resolve().as_uri()+'?mode=ro',uri=True) as l:
        assert d.execute('pragma integrity_check').fetchone()==l.execute('pragma integrity_check').fetchone()==('ok',);v=p.read(d,'head');assert v==p.read(l,'mirror')==e['states'][arm] and d.execute('select previous from head').fetchone()==(None,)
        blobs=dict(d.execute('select hash,output from blobs'));acks=dict(d.execute('select revision,digest from acks'));index={oid:(eid,ip,h,size) for eid,oid,ip,h,size in d.execute('select id,operation,issuer,hash,bytes from entries')};assert not d.execute('select * from quarantine').fetchall();cur=c.genesis(cfg);seen=[];unique=set();size=0
        for oid,rev,raw,cp in d.execute('select id,revision,command,checkpoint from operations order by revision'):
            cmd=json.loads(raw);assert raw.encode()==q.canon(cmd) and p.digest(cmd)==oid and cmd[0]=='put' and rev==len(seen)+1;_,req,rec,ip,h=cmd;eid,jp,jh,nbytes=index[oid];assert (ip,h)==(jp,jh) and eid==p.digest([req,ip]) and ip in cfg['issuers'];a=q.check(pin,b'request',req);k=(a['n'],a['source']);assert k not in seen;out=blobs[h];g=q.graph(k[0]);assert q.sha(out)==h and len(out)==nbytes and q.reuse(req,g,pin,ip,cfg['runtime'],rec,out)==expected[k] and proof(g,k[1],out);seen.append(k)
            if h not in unique:unique.add(h);size+=len(out)
            assert rev<=m.LIMIT[0] and size<=m.LIMIT[1];cur=dict(scope=cur['scope'],revision=rev,tail=p.digest(['live-checkpoint-step-v1',p.digest(cur),oid,rev]),entries=rev,bytes=size,quarantined=0);assert json.loads(cp)==cur and acks[rev]==p.digest(cur)
        assert seen==want[arm] and cur==v and set(acks)==set(range(1,len(seen)+1)) and unique==set(blobs) and len(index)==len(seen);count+=len(seen)
print(f'PASS: {len(seq)} events x 4 routes, 5 oracle outputs, {count} signed entries, {count} historical ACKs, {2*count+1} signature bindings, 3 policy controls, matched quotas')
