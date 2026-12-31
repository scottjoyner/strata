"""Historical graph/asset revalidation bracket around non-authorizing Strata review.
No serving calls, reservations, or execution. Input files are isolated copies.
"""
import hashlib,json,pathlib,subprocess,sys,time
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def read(p,limit):
    with p.open('rb') as f: raw=f.read(limit+1)
    need(0<len(raw)<=limit,'file bound');return raw
def invoke(args):
    p=subprocess.run([str(x) for x in args],capture_output=True,timeout=30)
    need(p.returncode==0,p.stderr.decode(errors='replace'));return p.stdout
root,nas,planner,review,old_harness,out=map(P,sys.argv[1:7])
matrix_pin,small_pin,large_pin,planner_pin,expected=sys.argv[7:12]
out.mkdir()
need(sha(read(planner,16000000))==planner_pin,'planner executable pin')
need(sha(read(root/'matrix-v2.json',65536))==matrix_pin,'matrix pin')
args=[planner,root,nas,matrix_pin,'x1-370',small_pin,large_pin]
before={s:sha(read(root/s/'spatial.sgj',1000000)) for s in ['small','large']}
t0=time.time_ns()
first=invoke(args);need(sha(first)==expected,'native advice exact parity')
(out/'first.json').write_bytes(first)
data=json.loads(first);need(data['admission']=='HOLD' and data['production_execution_authorized'] is False,'historical contract')
# Re-use R56D3A packet conversion and all synthetic controls, then observe real host.
invoke([sys.executable,old_harness,out/'first.json',expected,review,out/'packets'])
rows=[]
for p in data['profiles']:
    name=p['scene']+'-'+p['storage'];packet=out/'packets'/(name+'.txt')
    pin=sha(read(packet,65536));ctx=[expected,p['profile'],p['catalog'],p['source'],p['host'],p['scene'],p['storage']]
    raw=invoke([review,packet,pin,*ctx,'observe-host'])
    (out/(name+'.observed.json')).write_bytes(raw)
    r=json.loads(raw);need(r['admission']=='HOLD' and r['execution_authorized'] is False and r['capacity_reserved'] is False,'authority leak')
    need(sum(r[k] for k in ['regenerate','uncertain','reuse_review','resource_hold'])==64,'row coverage')
    rows.append(dict(scene=p['scene'],storage=p['storage'],packet_sha256=pin,**r))
second=invoke(args);need(first==second,'post-review native replay drift')
(out/'second.json').write_bytes(second)
after={s:sha(read(root/s/'spatial.sgj',1000000)) for s in ['small','large']}
need(before==after,'graph mutated')
need(sha(read(planner,16000000))==planner_pin,'planner changed')
# No execution between checks; no guarantee against concurrent noncooperating mutation.
summary=dict(status='PASS',scope='isolated-historical-revalidation-observed-host-shadow',planner_sha256=planner_pin,native_output_sha256=expected,pre_post_exact=True,native_evaluations=1536,native_replays=1536,observed_rows=sum(x['rows'] for x in rows),graphs_unchanged=len(before),graph_sha256=before,profiles=rows,elapsed_ns=time.time_ns()-t0,production_execution_authorized=False,capacity_reserved=False,admission='HOLD')
(out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary))
