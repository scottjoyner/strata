"""Separate process verifies signed envelope, journal-to-evidence binding and math."""
import json,pathlib,sqlite3,sys
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
p=pathlib.Path(sys.argv[1]);pin=sys.argv[2];obj=json.loads((p/'evidence.json').read_text());raw=obj['payload'].encode();assert len(raw)<65536
Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(obj['signature']),q.D+b'cas-benchmark\0'+raw)
e=json.loads(raw);cfg=e['config'];assert q.canon(e)==raw and cfg['root']==pin
with sqlite3.connect((p/'witness.db').resolve().as_uri()+'?mode=ro',uri=True) as d:
    assert d.execute('pragma integrity_check').fetchone()==('ok',);assert json.loads(d.execute('select value from config').fetchone()[0])==cfg
    ops=set();unique=set();total=0
    for eid,req,ip,r,h,out in d.execute('select e.id,e.request,e.issuer,e.receipt,e.hash,b.output from entries e join blobs b on e.hash=b.hash'):
        req=json.loads(req);r=json.loads(r);a=q.check(pin,b'request',req);g=q.graph(a['n']);assert q.sha(out)==h and q.reuse(req,g,pin,ip,cfg['runtime'],r,out)==q.oracle(g,a['source']);assert eid==q.sha(q.canon([req,ip]));ops.add(q.sha(q.canon(['put',req,r,ip,h])));unique.add(h)
    assert len(ops)==5 and len(unique)==4
    ip,cmd=d.execute('select * from quarantine').fetchone();cmd=json.loads(cmd);assert q.check(pin,b'live-quarantine',cmd)==dict(issuer=ip,sequence=1,scope=cfg['scope']);ops.add(q.sha(q.canon(['quarantine',cmd])))
    prev=q.sha(q.canon(cfg));count=0
    for rev,old,op,h in d.execute('select * from journal order by revision'):
        count+=1;assert rev==count and old==prev and op in ops and h==q.sha(q.canon(['cas-witness-v1',rev,old,op]));ops.remove(op);prev=h
    assert not ops and count==e['final_revision']==6
    assert d.execute('select count(*),sum(length(output)) from blobs').fetchone()==(4,e['unique_bytes'])
    assert d.execute('select count(*) from entries where issuer not in (select issuer from quarantine)').fetchone()==(1,)
assert len(e['rows'])==4 and all(len(r['pairs'])==16 and all(len(v)==2 and all(type(t) is int and t>0 for t in v) for v in r['pairs']) for r in e['rows'])
print('PASS: 5 signed entries, 4 distinct output blobs, 6 journal operations, 1 eligible entry, 64 signed timing pairs')
