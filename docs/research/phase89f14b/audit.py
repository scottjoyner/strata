"""Audit signed benchmark claims and all retained mathematical outputs independently."""
import json,pathlib,sqlite3,sys
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from live import summary,SIZES,H
p=pathlib.Path(sys.argv[1]);pin=sys.argv[2];obj=json.loads((p/'evidence.json').read_text());raw=obj['payload'].encode();sig=bytes.fromhex(obj['signature']);assert len(raw)<131072 and len(sig)==64
Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(sig,q.D+b'live-benchmark\0'+raw)
e=json.loads(raw);assert q.canon(e)==raw;cfg=e['config'];assert cfg['root']==pin and q.sha(q.canon(e['runtime']))==cfg['runtime'];assert e['runtime']['adapter']==q.filehash(pathlib.Path(__file__).with_name('live.py'))
with sqlite3.connect((p/'witness.db').resolve().as_uri()+'?mode=ro',uri=True) as d:
    assert d.execute('PRAGMA integrity_check').fetchone()==('ok',)
    assert json.loads(d.execute('SELECT value FROM config').fetchone()[0])==cfg
    rr=d.execute('SELECT id,issuer,request,receipt,output FROM results').fetchall();qq=d.execute('SELECT issuer,sequence,command FROM quarantine').fetchall()
    assert len(rr)==12 and len(qq)==1
    issuer,seq,cmd=qq[0];assert q.check(pin,b'live-quarantine',json.loads(cmd))==dict(issuer=issuer,sequence=seq,scope=cfg['scope'])
    assert seq==1 and issuer==cfg['issuers'][1]
    ids=set();total=0
    for oid,ip,req,r,out in rr:
        req=json.loads(req);r=json.loads(r);a=q.check(pin,b'request',req);n,s=a['n'],a['source'];assert n in SIZES and 0<=s<3 and ip==cfg['issuers'][s%2];assert q.sha(q.canon(req))==oid and oid not in ids;ids.add(oid)
        g=q.graph(n);assert q.reuse(req,g,pin,ip,cfg['runtime'],r,out)==q.oracle(g,s)
        row=next(x for x in e['rows'] if x['id']==oid);assert (row['n'],row['source'])==(n,s) and q.check(ip,b'output',r)['fresh_ns']==row['seed_ns'];assert len(row['pairs'])==H and all(len(t)==2 and all(type(v) is int and v>0 for v in t) for t in row['pairs']);total+=len(out)
    assert len(e['rows'])==12 and len(ids)==12 and total==e['before']['bytes']==e['after']['bytes'];assert e['after']['count']==12 and e['eligible_after_restart']==8
print('Audit PASS: 12 independently recomputed results, 26 signatures (12 requests, 12 receipts, 1 quarantine, 1 timing envelope), 384 paired timing claims; SQLite custody and quarantine verified')
print(json.dumps(summary(e),indent=2))
