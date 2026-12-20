import json, pathlib, hashlib
p=pathlib.Path('.')
files=['graph.py','run.py','test_graph.py','trace_adapter.py']
refs={v:{r['receipt']['operation_id']:r['receipt'] for r in json.loads((p/f'parent/v{v}/bundle-12-shared.json').read_text())['records']} for v in (1,2)}
seen=set()
for line in (p/'adapter.tsv').read_text().splitlines():
    v,op,status,digest,value=line.split('\t',4); v=int(v)
    assert (v,op) not in seen; seen.add((v,op))
    assert status=='ARCHIVE_ONLY' and json.loads(value)==refs[v][op]['output'] and len(digest)==64
assert seen=={(v,op) for v in refs for op in refs[v]}
seen_masks=set(); comparisons=0
for line in (p/'masks.tsv').read_text().splitlines():
    v,mask,payload=line.split('\t',2); v,mask=int(v),int(mask)
    assert (v,mask) not in seen_masks; seen_masks.add((v,mask))
    got=json.loads(payload); expected={op:r['output'] if mask<16 and not (mask&(1<<files.index(r['descriptor']['input_name']))) else None for op,r in refs[v].items()}
    assert got['records']==expected and got['eligible']==sum(x is not None for x in expected.values()) and got['production_authorized'] is False and got['mode']=='captured-current'
    comparisons+=len(expected)
assert seen_masks=={(v,m) for v in (1,2) for m in range(18)}
print(f'PASS archive outputs {len(seen)}; diagnostic cases {len(seen_masks)}; diagnostic decisions {comparisons}')
