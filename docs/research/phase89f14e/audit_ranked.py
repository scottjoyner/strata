"""Read-only reconstruction of the frozen plan, outputs, and signed CAS journals."""
import json,pathlib,sqlite3,sys
import ranked as r
import qualify as q
p=pathlib.Path(sys.argv[1]);pin=sys.argv[2];e=q.check(pin,b'ranked-benchmark',json.loads((p/'evidence.json').read_text()));cfg=e['config'];assert cfg['root']==pin
plan=r.freeze();raw=(p/'plan.json').read_bytes();assert q.canon(plan)==raw and q.sha(raw)==e['plan_sha'];assert e['scenario'] in ('aligned','stress')
h=(8,16,40,32,24,40,48) if e['scenario']=='aligned' else (16,8,48,40,32,2,2)
assert len(e['results'])==len(plan['rows'])==7
for i,(row,expected) in enumerate(zip(e['results'],plan['rows'])):
    assert row['index']==i and row['actual']==h[i] and row['output_sha']==q.sha(q.oracle(q.graph(expected['n']),expected['source']))
    assert set(row['elapsed_ns'])==set(r.ARMS) and all(type(v) is int and v>0 for v in row['elapsed_ns'].values())
assert e['checks']==4*sum(x+1 for x in h)
assert e['totals_ns']=={arm:sum(x['elapsed_ns'][arm] for x in e['results']) for arm in r.ARMS}
for arm in r.ARMS[1:]:
    want={(plan['rows'][i]['n'],plan['rows'][i]['source']):e['results'][i]['output_sha'] for i in plan['selected'][arm]};seen={};ops=set();total=0
    with sqlite3.connect((p/(arm+'.db')).resolve().as_uri()+'?mode=ro',uri=True) as d:
        assert d.execute('pragma integrity_check').fetchone()==('ok',) and not d.execute('pragma foreign_key_check').fetchall()
        assert json.loads(d.execute('select value from config').fetchone()[0])==cfg;assert (cfg['max_entries'],cfg['max_bytes'])==r.LIMIT
        for eid,req,ip,rec,digest,out in d.execute('select e.id,e.request,e.issuer,e.receipt,e.hash,b.output from entries e join blobs b on e.hash=b.hash'):
            req=json.loads(req);rec=json.loads(rec);x=q.check(pin,b'request',req);key=(x['n'],x['source']);assert ip in cfg['issuers'] and key not in seen and eid==q.sha(q.canon([req,ip]));g=q.graph(x['n']);assert q.reuse(req,g,pin,ip,cfg['runtime'],rec,out)==q.oracle(g,x['source']);assert digest==q.sha(out);seen[key]=digest;ops.add(q.sha(q.canon(['put',req,rec,ip,digest])));total+=len(out)
        assert seen==want and len(seen)<=r.LIMIT[0] and total<=r.LIMIT[1];assert d.execute('select count(*) from blobs').fetchone()==(len(seen),);assert d.execute('select count(*) from quarantine').fetchone()==(0,)
        prev=q.sha(q.canon(cfg));journal=d.execute('select revision,previous,operation,head from journal order by revision').fetchall();assert len(journal)==len(seen)
        for i,(rev,old,op,digest) in enumerate(journal,1):
            assert rev==i and old==prev and op in ops and digest==q.sha(q.canon(['cas-witness-v1',rev,old,op]));ops.remove(op);prev=digest
        assert not ops and e['states'][arm]==dict(revision=len(seen),head=prev,entries=len(seen),blobs=len(seen),bytes=total,quarantined=0)
print('PASS: 7 oracle outputs, 21 policy selections, 6 stored signed bindings, 6 journal mutations, equal quota and signed timing envelope')
