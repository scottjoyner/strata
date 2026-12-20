"""Independent proof, receipt, source and benchmark accounting verification."""
import csv, hashlib, importlib.util, json, pathlib, sqlite3, statistics, sys
P=pathlib.Path(__file__).resolve().parent; W=P/'work'/'phase80'; F=W/'parent'/'v4'
sys.path.insert(0,str(W.parent));import exchange as x
sha=lambda b:hashlib.sha256(b).hexdigest()
trust=json.loads((F/'trust.json').read_bytes()); req={int(k):v for k,v in trust['request'].items()}
proofs=[x.verify((F/f'bundle-12-{m}.json').read_bytes(),trust['key_pin'],trust['manifest'],req) for m in ('shared','individual')];assert proofs[0]==proofs[1]
pin=sha(b'phase79-library-v1\0'+sha((F/'trust.json').read_bytes()).encode()+trust['manifest']['root'].encode()+trust['manifest']['context_sha256'].encode());assert pin==json.loads((W.parent/'enrollment.json').read_text())['library_pin']
spec=importlib.util.spec_from_file_location('reference',F/'verifier.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
rows=list(csv.DictReader((W/'profiles.tsv').open(),delimiter='\t'));cohorts=list(csv.DictReader((W/'cohorts.tsv').open(),delimiter='\t')); seen={};decisions=0;withheld=0;valid=0
for r in rows:
 k=tuple(int(r[n]) for n in ('round','arm','index'));assert k not in seen;seen[k]=r
 payload=json.loads(r['payload']); assert payload['snapshot']==pin and payload['mode']=='captured-current' and payload['production_authorized'] is False
 expected={}
 for rec in proofs[0].values():
  d=rec['descriptor'];raw=(W/f'case{r["mask"]}'/'inputs'/d['input_name']).read_bytes();val=mod.compute(d['operation'],raw);ok=sha(raw)==d['input_sha256'];expected[rec['operation_id']]=val if ok else None
  if ok:assert val==rec['output'];valid+=1
  else:withheld+=1
  decisions+=1
 assert payload['records']==expected and payload['eligible']==sum(v is not None for v in expected.values())
 assert r['digest']==sha(b'phase89b-gate-v1\0'+x.canonical(f'request-{k[2]}')+b':1:3:0:'+sha(r['payload'].encode()).encode())
 assert sum(int(r[n]) for n in ('policy_ns','row_ns','auth_ns','context_ns','source_ns','output_ns','commit_ns'))<=int(r['total_ns'])
assert set(seen)=={(i,a,j) for i in range(12) for a in (0,1,2) for j in range(16)}
for i in range(12):
 for j in range(16):
  a,b,c=seen[i,0,j],seen[i,1,j],seen[i,2,j];assert all(a[n]==b[n]==c[n] for n in ('mask','digest','payload'))
for r in cohorts:
 i,a=int(r['round']),int(r['arm']);assert int(r['query_ns'])==sum(int(seen[i,a,j]['total_ns']) for j in range(16))
for p in sorted(W.glob('cohort-*.sqlite')):
 with sqlite3.connect(p) as d:
  assert d.execute('select revision from policy').fetchone()==(4,) and d.execute('select count(*) from denied').fetchone()==(4,) and d.execute('select count(*) from requests').fetchone()==(16,) and d.execute('pragma integrity_check').fetchone()==('ok',)
assert len(list(W.glob('cohort-*.sqlite')))==36
stats={}
for a in (0,1,2):
 rs=[r for r in rows if int(r['arm'])==a];cs=[r for r in cohorts if int(r['arm'])==a]
 stats[str(a)]={'query_median_us':statistics.median(int(r['total_ns']) for r in rs)/1000,'query_total_ms':sum(int(r['total_ns']) for r in rs)/1e6,'charged_ms':sum(int(r[n]) for r in cs for n in ('startup_ns','query_ns','teardown_ns'))/1e6,'profile_median_us':{n:statistics.median(int(r[n]) for r in rs)/1000 for n in ('policy_ns','row_ns','auth_ns','context_ns','source_ns','output_ns','commit_ns')}}
summary={'native_assertions':689,'paired_batches':384,'paired_output_decisions':4608,'independent_output_decisions':decisions,'receipt_digests':len(rows),'eligible_decisions':valid,'withheld_decisions':withheld,'durable_revoke_audits':36,'stats':stats,'production_authorized':False}
(P/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
