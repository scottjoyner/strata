"""Independent read-only verification of the benchmark and both durable archives."""
import json,pathlib,sqlite3,sys
import bench as b,checkpoint as c,protected_live as p,qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from live import proof
D=pathlib.Path(sys.argv[1]);pin=sys.argv[2];obj=json.loads((D/'evidence.json').read_text());raw=obj['payload'].encode();assert len(raw)<262144
Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(obj['signature']),q.D+b'protected-economics\0'+raw)
e=json.loads(raw);assert raw==q.canon(e);cfg=e['config'];assert cfg['root']==pin and cfg['max_entries']==22 and cfg['max_bytes']==2097152
keys=[(128,i) for i in range(b.PREFILL)]+[(n,s) for n in b.SIZES for s in (11,19)];expected={};count=0
for i,(row,(n,s)) in enumerate(zip(e['rows'],keys)):
    assert (row['n'],row['source'])==(n,s);out=q.oracle(q.graph(n),s);assert row['output_sha']==q.sha(out);expected[n,s]=out
    assert set(row['arms'])==set(b.ARMS[1:] if i<b.PREFILL else b.ARMS)
    for arm,a in row['arms'].items():
        assert len(a['repeat_ns'])==(0 if i<b.PREFILL else b.REPEATS) and all(type(x) is int and x>0 for x in [a['initial_ns'],*a['repeat_ns']]);count+=1+len(a['repeat_ns'])
assert len(e['rows'])==len(keys)==22 and count==e['checks']==194
for arm in ('legacy','compact'):
    with sqlite3.connect((D/f'{arm}-witness.db').resolve().as_uri()+'?mode=ro',uri=True) as d,sqlite3.connect((D/f'{arm}-receiver.db').resolve().as_uri()+'?mode=ro',uri=True) as l:
        assert d.execute('pragma integrity_check').fetchone()==l.execute('pragma integrity_check').fetchone()==('ok',)
        v=p.read(d,'head');assert v==p.read(l,'mirror')==e['states'][arm] and v['revision']==22 and d.execute('select previous from head').fetchone()==(None,)
        blobs=dict(d.execute('select hash,output from blobs'));acks=dict(d.execute('select revision,digest from acks'));assert set(acks)==set(range(1,23))
        if arm=='legacy':
            items={p.digest(['put',r['request'],r['receipt'],r['issuer'],r['hash']]):(eid,r) for eid,r in v['entries'].items()};entries=[(j['id'],j['revision'],items[j['id']][0],items[j['id']][1],j['previous']) for j in v['journal']];assert not v['quarantine'];cur=p.genesis(cfg)
        else:
            entries=[];cur=c.genesis(cfg);assert not d.execute('select * from quarantine').fetchall();index={oid:(eid,ip,h,size) for eid,oid,ip,h,size in d.execute('select id,operation,issuer,hash,bytes from entries')};snapshots={}
            for oid,rev,raw,cp in d.execute('select id,revision,command,checkpoint from operations order by revision'):
                cmd=json.loads(raw);assert raw.encode()==q.canon(cmd) and p.digest(cmd)==oid and cmd[0]=='put';_,req,rec,ip,h=cmd;eid,jp,jh,size=index[oid];assert (ip,h)==(jp,jh);entries.append((oid,rev,eid,dict(request=req,receipt=rec,issuer=ip,hash=h,bytes=size),None));snapshots[rev]=json.loads(cp)
        seen=set();unique=set();size=0
        for i,(oid,rev,eid,r,previous) in enumerate(entries,1):
            assert rev==i;req,rec,ip,h=r['request'],r['receipt'],r['issuer'],r['hash'];assert eid==p.digest([req,ip]) and oid==p.digest(['put',req,rec,ip,h]) and ip in cfg['issuers'];a=q.check(pin,b'request',req);key=(a['n'],a['source']);assert key==keys[i-1] and key not in seen;g=q.graph(key[0]);out=blobs[h];assert q.sha(out)==h and len(out)==r['bytes'] and q.reuse(req,g,pin,ip,cfg['runtime'],rec,out)==expected[key] and proof(g,key[1],out);seen.add(key)
            if h not in unique:unique.add(h);size+=len(out)
            assert size<=cfg['max_bytes']
            if arm=='legacy':
                assert previous==p.digest(cur);cur['entries'][eid]=r;cur['revision']=rev;cur['journal'].append(dict(id=oid,revision=rev,previous=previous))
            else:
                cur=dict(scope=cur['scope'],revision=rev,tail=p.digest(['live-checkpoint-step-v1',p.digest(cur),oid,rev]),entries=i,bytes=size,quarantined=0);assert snapshots[rev]==cur
            assert acks[rev]==p.digest(cur)
        assert cur==v and seen==set(keys) and unique==set(blobs) and len(entries)==22
        print(f'{arm}: PASS 22 signed entries, 22 historical ACK commitments, {size} unique output bytes, metadata {len(q.canon(v))} bytes')
print('PASS: 22 independent oracle outputs; 44 entry bindings, 89 signature bindings including aggregate envelope; 194 output comparisons reported; durable archive and historical quota parity')
