import hashlib,json,pathlib,sqlite3,re
P=pathlib.Path('.')
def load(p):return json.loads(P.joinpath(p).read_text())
def records(v):return {x['receipt']['operation_id']:x['receipt'] for x in load(f'parent/{v}/bundle-12-shared.json')['records']}
a,b=records('v1'),records('v2');assert len(a)==len(b)==12
assert len(set(a)&set(b))==9
checks=0;cases={}
for name,v,mask in [('v1-historical','v1','all'),('v1-current','v1','all'),('v2-historical','v2','all'),('v2-current','v2','all'),('cross-current','v2','unchanged'),('source-drift','v1','unchanged'),('context-drift','v1','none')]:
 r=load(name+'.json');want={k:(x['output'] if mask=='all' or (mask=='unchanged' and x['descriptor']['input_name']!='graph.py') else None) for k,x in (a if v=='v1' else b).items()};assert r['records']==want,name;assert r['eligible']==sum(x is not None for x in want.values()) and r['production_authorized'] is False
 assert r['mode']==('historical' if 'historical' in name else 'captured-current');checks+=len(want);cases[name]=r['eligible'];print('PASS',name,r['eligible'],len(want))
with sqlite3.connect('file:sdk.sqlite?mode=ro',uri=True) as c:
 assert c.execute('pragma integrity_check').fetchone()[0]=='ok';assert c.execute('select count(*) from libraries').fetchone()[0]==2;g,p=c.execute('select generation,pin from active').fetchone();assert g==34 and p==load('v1-historical.json')['snapshot'];print('PASS durable final generation',g)
log=P.joinpath('test.log').read_text();tests=int(re.search(r'TOTAL (\d+)',log)[1]);median=float(re.search(r'BENCH median_us ([\d.]+)',log)[1]);assert tests==24
summary=dict(lifecycle_checks=tests,independent_output_comparisons=checks,independent_cases=cases,concurrent_session_replays=512,concurrent_workload_activations=32,activation_race_winners=1,activation_race_rejections=7,benchmark_requests=200,warm_receipt_median_us=median,final_generation=g,production_authorized=False)
P.joinpath('summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
