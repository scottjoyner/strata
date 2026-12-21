"""Read-only replay of signed activation history, policy routes and oracle outputs."""
import json,pathlib,sqlite3,sys
import dynamic as m
import qualify as q
import ranked as r
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
p=pathlib.Path(sys.argv[1]);pin=sys.argv[2];obj=json.loads((p/'evidence.json').read_text());raw=obj['payload'].encode();assert len(raw)<262144
Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(obj['signature']),q.D+b'dynamic-benchmark\0'+raw)
e=json.loads(raw);assert raw==q.canon(e);cfg=e['config'];assert cfg['root']==pin and (cfg['max_entries'],cfg['max_bytes'],cfg['max_history'],cfg['max_archive_bytes'])==(2,524288,8,2097152)
assert q.filehash(m.P/'previous.zip')==m.PIN;assert e['scenario'] in ('shift','stationary');trace=m.trace(e['scenario']);assert len(trace)==len(e['events']) and e['checks']==3*len(trace)
pol={a:m.Policy(a=='dynamic') for a in m.ARMS[1:]};reqs={int(i):x for i,x in e['requests'].items()};ids={i:q.sha(q.canon(x)) for i,x in reqs.items()};expected={i:q.oracle(q.graph(r.N[i]),r.S[i]) for i in reqs};assert set(reqs)==set(trace)
for i,v in zip(trace,e['events']):
    assert v['index']==i and v['actions']=={'fresh':['fresh',[]],**{a:list(x.step(i)) for a,x in pol.items()}};assert set(v['elapsed_ns'])==set(m.ARMS) and all(type(t) is int and t>0 for t in v['elapsed_ns'].values())
assert e['totals_ns']=={a:sum(v['elapsed_ns'][a] for v in e['events']) for a in m.ARMS}
mutations=0;blobs=0
for arm in m.ARMS[1:]:
    with sqlite3.connect((p/(arm+'.db')).resolve().as_uri()+'?mode=ro',uri=True) as d:
        assert d.execute('pragma integrity_check').fetchone()==('ok',) and not d.execute('pragma foreign_key_check').fetchall();assert json.loads(d.execute('select value from config').fetchone()[0])==cfg
        rows=d.execute('select h.seq,h.command,h.request,h.receipt,h.hash,b.output from history h join blobs b on h.hash=b.hash order by seq').fetchall();ops=[(v['index'],v['actions'][arm][1]) for v in e['events'] if v['actions'][arm][0]=='activate'];assert len(rows)==len(ops)<=cfg['max_history'];active={};seen={}
        for k,((seq,cmd,req,rec,h,out),(i,v)) in enumerate(zip(rows,ops),1):
            cmd=json.loads(cmd);req=json.loads(req);rec=json.loads(rec);assert seq==k and req==reqs[i] and out==expected[i] and h==q.sha(out)
            assert q.check(pin,b'activate-v1',cmd)==dict(scope=cfg['scope'],seq=k,id=ids[i],receipt=q.sha(q.canon(rec)),output=h,victims=[ids[j] for j in v]);assert q.reuse(req,q.graph(r.N[i]),pin,cfg['issuer'],cfg['runtime'],rec,out)==out
            for j in v:del active[ids[j]]
            active[ids[i]]=(k,len(out));seen[h]=len(out);assert len(active)<=2 and sum(x[1] for x in active.values())<=524288 and sum(seen.values())<=2097152
        assert dict(d.execute('select id,seq from active'))=={i:x[0] for i,x in active.items()};assert dict(d.execute('select hash,length(output) from blobs'))==seen
        assert e['states'][arm]==dict(active={i:x[1] for i,x in active.items()},bytes=sum(x[1] for x in active.values()),history=len(rows),archive_bytes=sum(seen.values()));mutations+=len(rows);blobs+=len(seen)
print(f'PASS: {len(trace)*3} reconstructed routes, {len(expected)} independent oracle outputs, {mutations} signed activation records, {blobs} retained blobs; all historical quota snapshots and final active state verified')
