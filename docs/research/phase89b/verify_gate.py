import hashlib,json,pathlib,sqlite3,sys
import exchange as x
p=pathlib.Path(__file__).resolve().parent; root=p/'phase80'; enrollment=json.loads((p/'enrollment.json').read_text()); pin=enrollment['library_pin']
refs={}; names=['graph.py','run.py','test_graph.py','trace_adapter.py']
for v in (1,2,3):
    d=root/'parent'/f'v{v}'; t=json.loads((d/'trust.json').read_text()); m=t['manifest']; raw=(d/'bundle-12-shared.json').read_bytes(); rec=x.verify(raw,t['key_pin'],m,{int(i):op for i,op in t['request'].items()}); lp=x.sha(b'phase79-library-v1\0'+x.sha((d/'trust.json').read_bytes()).encode()+m['root'].encode()+m['context_sha256'].encode()); refs[lp]={r['operation_id']:r for r in rec.values()}
assert len(refs)==3 and pin in refs
seen=set(); comparisons=digests=0
for line in (root/'gate.tsv').read_text().splitlines():
    mask,epoch,rev,gen,digest,payload=line.split('\t',5); mask=int(mask); assert mask not in seen; seen.add(mask); j=json.loads(payload)
    expected={op:r['output'] if mask<16 and not(mask&(1<<names.index(r['descriptor']['input_name']))) else None for op,r in refs[pin].items()}
    assert j['records']==expected and j['eligible']==sum(v is not None for v in expected.values()) and j['snapshot']==pin and j['mode']=='captured-current' and j['production_authorized'] is False
    assert digest==x.sha(b'phase89b-gate-v1\0'+f'"case-{mask}":{epoch}:{rev}:{gen}:'.encode()+x.sha(payload.encode()).encode()); comparisons+=len(expected); digests+=1
assert seen==set(range(18))
archived=set(); archive_checks=0
for line in (root/'archives.tsv').read_text().splitlines():
    lp,digest,payload=line.split('\t',2); assert lp not in archived; archived.add(lp); j=json.loads(payload); assert j['records']=={op:r['output'] for op,r in refs[lp].items()} and j['mode']=='historical' and j['snapshot']==lp and j['production_authorized'] is False and j['eligible']==12; assert x.sha(payload.encode())==digest; archive_checks+=12; digests+=1
assert archived==set(refs)
with sqlite3.connect(f'file:{root}/gate.sqlite?mode=ro',uri=True) as c:
    assert c.execute('pragma integrity_check').fetchone()==('ok',); assert c.execute('pragma foreign_key_check').fetchall()==[]; assert c.execute('select epoch,revision from policy').fetchone()==(3,3); assert set(row[0] for row in c.execute('select pin from denied'))==set(refs); assert c.execute('select count(*) from libraries').fetchone()==(3,); assert c.execute('select epoch,count(*) from requests group by epoch order by epoch').fetchall()==[(1,18),(2,1)]
summary={'qualified_new_operations':12,'native_assertions':38,'captured_current_comparisons':comparisons,'historical_comparisons':archive_checks,'receipt_digest_comparisons':digests,'final_epoch':3,'final_revision':3,'revoked_libraries':3,'accepted_unique_requests':19,'production_authorized':False}
(p/'summary.json').write_text(json.dumps(summary,indent=2)+'\n'); print(json.dumps(summary,indent=2))
