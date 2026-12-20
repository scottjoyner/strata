"""Independent replay of retained benchmark output hashes, fixture proofs and receipt bindings."""
import json, hashlib, pathlib, sys, importlib.util
P=pathlib.Path(__file__).resolve().parent; W=P/'work'; F=W/'phase80'/'parent'/'v4'
sys.path.insert(0,str(W)); import exchange as x
sha=lambda b:hashlib.sha256(b).hexdigest()
trust=json.loads((F/'trust.json').read_bytes()); req={int(k):v for k,v in trust['request'].items()}
proofs=[x.verify((F/f'bundle-12-{m}.json').read_bytes(),trust['key_pin'],trust['manifest'],req) for m in ('shared','individual')];assert proofs[0]==proofs[1]
rec={(r['descriptor']['input_name'],r['descriptor']['operation']):r for r in proofs[0].values()}; pin=sha(b'phase79-library-v1\0'+sha((F/'trust.json').read_bytes()).encode()+trust['manifest']['root'].encode()+trust['manifest']['context_sha256'].encode());assert pin==json.loads((W/'enrollment.json').read_text())['library_pin']
spec=importlib.util.spec_from_file_location('reference',F/'verifier.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
files=['graph.py','run.py','test_graph.py','trace_adapter.py'];ops=['import_inventory','definition_inventory','literal_sha256_lines'];keys=[(f,o) for f in files for o in ops]
trials=json.loads((P/'trials.json').read_text());summary=json.loads((P/'summary.json').read_text()); counts={a:[0,0,0,0] for a in ('fresh','eager','lazy')}; decisions=0; receipts=0
seen=set()
for t in trials:
 k=t['round'],t['family'];assert k not in seen;seen.add(k)
 masks={'full-hit':[0]*4,'complete-miss':[15]*4,'mixed':[0,1,7,15]}[t['family']]
 for a,arm in t['arms'].items():
  assert [r['mask'] for r in arm['rows']]==masks;count=0
  for r in arm['rows']:
   raw={f:(W/'phase80'/f'case{r["mask"]}'/'inputs'/f).read_bytes() for f in files};out=[mod.compute(o,raw[f]) for f,o in keys];assert r['outputs']==[sha(x.canonical(v)) for v in out];decisions+=12
   valid={rec[k]['operation_id']:rec[k]['output'] if sha(raw[k[0]])==rec[k]['descriptor']['input_sha256'] else None for k in keys};n=sum(v is not None for v in valid.values());assert r['query']==(a=='eager' or (a=='lazy' and n>0));assert r['reused']==(n if r['query'] else 0) and r['computed']==12-r['reused']
   if r['query']:
    z=json.loads(r['payload']);assert z['snapshot']==pin and z['mode']=='captured-current' and z['records']==valid and z['eligible']==n and z['production_authorized'] is False
    digest=sha(b'phase89b-gate-v1\0'+x.canonical(f'request-{count}')+b':1:3:0:'+sha(r['payload'].encode()).encode());assert digest==r['digest'];count+=1;receipts+=1
   else:assert r['payload'] is None and r['digest'] is None
   counts[a][0]+=r['reused'];counts[a][1]+=r['computed'];counts[a][2]+=r['query']
  assert arm['revoked']==bool(count);counts[a][3]+=arm['revoked']
assert len(seen)==36
for a,c in counts.items():assert c==[summary['aggregate'][a][k] for k in ('reused','computed','queries','gate_starts')]
print(f'PASS independent output hashes {decisions}; gate receipt digests {receipts}; proof modes 2; counts and scope PASS')
