"""Audit frozen plan, signed timing envelope, database contents and oracle outputs."""
import json,pathlib,sqlite3,sys
import adaptive as a
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
p=pathlib.Path(sys.argv[1]);pin=sys.argv[2];obj=json.loads((p/'evidence.json').read_text());raw=obj['payload'].encode();assert len(raw)<=65536
Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(obj['signature']),q.D+b'adaptive-benchmark\0'+raw)
e=json.loads(raw);assert q.canon(e)==raw;cfg=e['config'];assert cfg['root']==pin
planraw=(p/'plan.json').read_bytes();assert q.sha(planraw)==e['plan_sha'];expected=dict(calibration=a.calibration(),plan=a.plan(a.calibration()),limits=a.LIMITS,parent=a.PIN);assert planraw==q.canon(expected)
rows=e['results'];assert len(rows)==len(expected['plan'])==18
for row,r in zip(rows,expected['plan']):
    assert all(row[k]==v for k,v in r.items());assert row['output_sha']==q.sha(q.oracle(q.graph(r['n']),r['source']));assert set(row['elapsed_ns'])=={'fresh','adaptive','always'} and all(type(v) is int and v>0 for v in row['elapsed_ns'].values())
assert e['output_checks']==sum(3*(r['h']+1) for r in rows)
assert e['totals_ns']=={arm:sum(r['elapsed_ns'][arm] for r in rows) for arm in ('fresh','adaptive','always')}
for arm in ('adaptive','always'):
    expected_rows={(r['n'],r['source']):r['output_sha'] for r in rows if arm=='always' or r['route']=='cache'};seen={};ops=set()
    with sqlite3.connect((p/(arm+'.db')).resolve().as_uri()+'?mode=ro',uri=True) as d:
        assert d.execute('pragma integrity_check').fetchone()==('ok',);assert not d.execute('pragma foreign_key_check').fetchall();stored=json.loads(d.execute('select value from config').fetchone()[0]);assert stored['root']==pin and stored['runtime']==cfg['runtime'];prev=q.sha(q.canon(stored))
        for eid,req,ip,rec,h,out in d.execute('select e.id,e.request,e.issuer,e.receipt,e.hash,b.output from entries e join blobs b on e.hash=b.hash'):
            req=json.loads(req);rec=json.loads(rec);x=q.check(pin,b'request',req);key=(x['n'],x['source']);assert key not in seen and ip in cfg['issuers'];assert eid==q.sha(q.canon([req,ip]));assert q.sha(out)==h and q.reuse(req,q.graph(x['n']),pin,ip,cfg['runtime'],rec,out)==q.oracle(q.graph(x['n']),x['source']);seen[key]=h;ops.add(q.sha(q.canon(['put',req,rec,ip,h])))
        assert seen==expected_rows;assert len(seen)==d.execute('select count(*) from blobs').fetchone()[0]
        journal=d.execute('select revision,previous,operation,head from journal order by revision').fetchall();assert len(journal)==len(ops)
        for i,(rev,old,op,h) in enumerate(journal,1):
            assert rev==i and old==prev and op in ops and h==q.sha(q.canon(['cas-witness-v1',rev,old,op]));ops.remove(op);prev=h
        state=e[arm+'_state'];assert not ops and state['revision']==len(journal) and state['head']==prev and state['entries']==len(seen) and state['bytes']==sum(8*n for n,s in seen) and state['quarantined']==0
print('PASS: 18 frozen decisions, 18 independent oracle outputs, 20 stored entry bindings, 20 journal operations; signed aggregate timings verified')
