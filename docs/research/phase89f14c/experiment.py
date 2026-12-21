"""New graph sizes, alternate sources, isolated witness custody and durable lookup."""
import base64,json,os,pathlib,sqlite3,subprocess,sys,tempfile,statistics,shutil
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
P=pathlib.Path(__file__).resolve().parent
SIZES=(8192,32768); H=16; W=65530; R=65532

def run(dest):
    dest.mkdir();root=Ed25519PrivateKey.generate();ks=[Ed25519PrivateKey.generate() for _ in range(2)];rp=q.public(root);ips=list(map(q.public,ks));rt=q.sha(q.canon([q.runtime(),q.filehash(P/'cas.py')]));cfg=dict(root=rp,issuers=ips,runtime=rt,scope=q.sha(q.canon([rp,ips,rt])),sizes=list(SIZES),max_entries=5,max_bytes=8*sum(SIZES)*2)
    checks=0; rows=[]; saved=[]
    def check(v):
        nonlocal checks
        q.need(v);checks+=1
    with tempfile.TemporaryDirectory(prefix='89f14c-') as td:
        p=pathlib.Path(td);p.chmod(0o755);code=p/'code';code.mkdir();private=p/'private';private.mkdir(mode=0o700);os.chown(private,W,W)
        for n in ('cas.py','qualify.py','live.py'):shutil.copyfile(P/n,code/n);(code/n).chmod(0o444)
        code.chmod(0o555);db=private/'witness.db'
        def drop(uid,*args):return ['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,*args]
        def start():return subprocess.Popen(drop(W,'-B',str(code/'cas.py'),str(db),q.canon(cfg).decode()),stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        c=start()
        def raw(x):
            c.stdin.write(q.canon(x)+b'\n');c.stdin.flush();return json.loads(c.stdout.readline())
        def call(x):
            r=raw(x);q.need(r['ok']);return r['result']
        def stop():c.stdin.close();c.stdout.close();q.need(c.wait(timeout=10)==0)
        def get(req,i,g):
            v=call(dict(op='get',id=q.sha(q.canon([req,ips[i]]))));return q.reuse(req,g,rp,ips[i],rt,v['receipt'],base64.b64decode(v['output'],validate=True))
        check(call(dict(op='status'))['revision']==0)
        for n in SIZES:
            g=q.graph(n)
            for s in (3,7):
                req=q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(g),n=n,source=s,runtime=rt));out,seed=q.timed(lambda:q.fresh(req,g,rp,rt));check(out==q.oracle(g,s))
                r,sg=q.timed(lambda:q.sign(ks[0],b'output',dict(request=q.sha(q.canon(req)),output=q.sha(out),bytes=len(out),fresh_ns=seed,runtime=rt)))
                x=dict(op='put',request=req,receipt=r,issuer=ips[0],output=base64.b64encode(out).decode());answer,put=q.timed(lambda:call(x));check(call(dict(op='lookup',id=answer['operation']))['status']=='committed');pairs=[]
                for j in range(H):
                    f=lambda:q.fresh(req,g,rp,rt);b=lambda:get(req,0,g)
                    if j%2==0:a,fn=q.timed(f);v,rn=q.timed(b)
                    else:v,rn=q.timed(b);a,fn=q.timed(f)
                    check(a==v==out);pairs.append([fn,rn])
                rows.append(dict(n=n,source=s,seed_ns=seed,sign_ns=sg,put_ns=put,pairs=pairs));saved.append((req,r,out,x,answer))
        st=call(dict(op='status'));check(st['entries']==st['blobs']==4 and st['bytes']==cfg['max_bytes'])
        req,r,out,x,_=saved[0];second=q.sign(ks[1],b'output',q.check(ips[0],b'output',r));x2={**x,'issuer':ips[1],'receipt':second};oid=q.sha(q.canon(['put',req,second,ips[1],q.sha(out)]));check(call(dict(op='lookup',id=oid))['status']=='unknown')
        # Send mutation, deliberately do not read its reply. EOF causes service exit after processing.
        c.stdin.write(q.canon(x2)+b'\n');c.stdin.flush();c.stdin.close();check(c.wait(timeout=10)==0);c.stdout.close();c=start()
        ans=call(dict(op='lookup',id=oid));check(ans['status']=='committed' and ans['revision']==5);check(call(x2)==ans)
        st2=call(dict(op='status'));check(st2['entries']==5 and st2['blobs']==4 and st2['bytes']==st['bytes']);check(get(req,1,q.graph(SIZES[0]))==out)
        # Both identities point to the same bytes; quarantine only the first issuer.
        command=q.sign(root,b'live-quarantine',dict(issuer=ips[0],sequence=1,scope=cfg['scope']));call(dict(op='quarantine',command=command));stop();c=start();check(call(dict(op='status'))['revision']==6)
        for req,r,out,x,answer in saved:
            check(raw(dict(op='get',id=q.sha(q.canon([req,ips[0]]))))=={'ok':False});check(call(dict(op='lookup',id=answer['operation']))['status']=='committed')
        check(get(saved[0][0],1,q.graph(SIZES[0]))==saved[0][2]);check(call(dict(op='status'))['bytes']==st['bytes']);stop()
        # A distinct unprivileged process cannot open witness storage.
        probe=subprocess.run(drop(R,'-c','import pathlib,sys; pathlib.Path(sys.argv[1]).read_bytes()',str(db)),capture_output=True,text=True);check(probe.returncode!=0 and 'PermissionError' in probe.stderr)
        # Independently recompute custody and chain, including quarantined data.
        with sqlite3.connect(db) as d:
            check(d.execute('pragma integrity_check').fetchone()==('ok',));prev=q.sha(q.canon(cfg));count=0
            for rev,old,op,h in d.execute('select * from journal order by revision'):
                count+=1;check(rev==count and old==prev and h==q.sha(q.canon(['cas-witness-v1',rev,old,op])));prev=h
            for eid,req,ip,r,h,out in d.execute('select e.id,e.request,e.issuer,e.receipt,e.hash,b.output from entries e join blobs b on e.hash=b.hash'):
                req=json.loads(req);a=q.check(rp,b'request',req);g=q.graph(a['n']);check(q.sha(out)==h and q.reuse(req,g,rp,ip,rt,json.loads(r),out)==q.oracle(g,a['source']));check(eid==q.sha(q.canon([req,ip])))
            check(count==6)
        shutil.copyfile(db,dest/'witness.db')
    summary=[]
    for n in SIZES:
        rr=[r for r in rows if r['n']==n];f=sum(r['seed_ns']+sum(v[0] for v in r['pairs']) for r in rr);b=sum(r['seed_ns']+r['sign_ns']+r['put_ns']+sum(v[1] for v in r['pairs']) for r in rr);summary.append(dict(n=n,pairs=2*H,savings_pct=100*(f-b)/f,fresh_median_ms=statistics.median(v[0] for r in rr for v in r['pairs'])/1e6,reuse_median_ms=statistics.median(v[1] for r in rr for v in r['pairs'])/1e6))
    evidence=dict(checks=checks,rows=rows,summary=summary,unique_bytes=st['bytes'],dedup_bytes=len(saved[0][2]),final_revision=6,config=cfg);(dest/'evidence.json').write_text(json.dumps(q.sign(root,b'cas-benchmark',evidence),indent=2)+'\n');print(json.dumps({k:v for k,v in evidence.items() if k not in ('rows','config')},indent=2))
if __name__=='__main__':run(pathlib.Path(sys.argv[1]))
