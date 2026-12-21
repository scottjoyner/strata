"""Independent Linux process qualification of live CAS metadata recovery."""
import base64,json,os,pathlib,shutil,socket,sqlite3,subprocess,sys,tempfile,time
import protected_live as p
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
P=pathlib.Path(__file__).resolve().parent

def role(base,mode,point,cmd):
    b=pathlib.Path(base);cfg=json.loads((b/'config.json').read_text());s=b/'rpc.sock';l=b/'receiver/local.db'
    uid=p.W if mode=='serve' else p.R
    assert os.getuid()==os.geteuid()==os.getgid()==uid and not os.getgroups()
    proc=dict(x.split(':',1) for x in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in x)
    assert proc['NoNewPrivs'].strip()=='1' and all(int(proc[k],16)==0 for k in ('CapEff','CapPrm','CapBnd','CapInh','CapAmb'))
    try:
        if mode=='deny':
            for f in (b/'witness/state.db',b/'witness'):
                try:os.open(f,os.O_RDONLY)
                except PermissionError:pass
                else:raise AssertionError('witness accessible')
            v='denied'
        elif mode=='rpc':v=p.rpc(s,cmd)
        else:v=p.gate(l,s,cmd,lambda n:os._exit(23) if n==point else None)
        print(json.dumps(dict(ok=True,result=v)),flush=True)
    except (ValueError,KeyError,TypeError,OSError,sqlite3.Error):print(json.dumps(dict(ok=False)),flush=True)

def main():
    assert os.geteuid()==0
    start=time.perf_counter();checks=0;faults=[]
    def check(x):
        nonlocal checks
        assert x;checks+=1
    root=Ed25519PrivateKey.generate();a,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate();rp=q.public(root);ips=[q.public(a),q.public(b)]
    rt=p.digest([q.runtime(),q.filehash(p.__file__)]);cfg=dict(root=rp,issuers=ips,runtime=rt,scope=p.digest([rp,ips,rt]),sizes=[8192,32768],max_entries=3,max_bytes=327680)
    def make(n,s,k):
        g=q.graph(n);req=q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(g),n=n,source=s,runtime=rt));out,ns=q.timed(lambda:q.fresh(req,g,rp,rt));check(out==q.oracle(g,s));rec=q.sign(k,b'output',dict(request=p.digest(req),output=q.sha(out),bytes=len(out),fresh_ns=ns,runtime=rt));return dict(op='put',request=req,receipt=rec,issuer=q.public(k),output=base64.b64encode(out).decode())
    A=make(8192,11,a);B=make(8192,11,b);C=make(32768,19,a);extra=make(8192,12,b)
    Q=dict(op='quarantine',command=q.sign(root,b'live-quarantine',dict(issuer=ips[0],sequence=1,scope=cfg['scope'])))
    def oid(c):return p.digest(p.intent(c)[0])
    def get(c):return dict(op='get',id=p.digest([c['request'],c['issuer']]))
    with tempfile.TemporaryDirectory(prefix='89f15-') as td:
        t=pathlib.Path(td);t.chmod(0o755);code=t/'code';code.mkdir()
        for n in ('protected_live.py','qualify_live.py','qualify.py','live.py'):shutil.copyfile(P/n,code/n);(code/n).chmod(0o444)
        for name,uid in [('receiver',p.R),('witness',p.W)]:d=t/name;d.mkdir(mode=0o700);os.chown(d,uid,uid)
        l=t/'receiver/local.db';w=t/'witness/state.db';sock=t/'rpc.sock';(t/'config.json').write_bytes(q.canon(cfg));p.provision(l,w,cfg)
        for f,uid in [(l,p.R),(w,p.W)]:os.chown(f,uid,uid);f.chmod(0o600)
        def drop(uid,*args):return ['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,'-B','-I',*map(str,args)]
        def start_server():
            s=socket.socket(socket.AF_UNIX);s.bind(str(sock));os.chown(sock,0,p.R);sock.chmod(0o660);s.listen(8)
            wrapper="import sys,json,pathlib;sys.path.insert(0,sys.argv[1]);import protected_live as p;p.serve(sys.argv[2],int(sys.argv[3]),json.loads(pathlib.Path(sys.argv[4]).read_text()))"
            proc=subprocess.Popen(drop(p.W,'-c',wrapper,code,w,s.fileno(),t/'config.json'),pass_fds=(s.fileno(),),cwd=t/'witness');s.close();return proc
        def stop(proc):proc.terminate();proc.wait(timeout=5);sock.unlink()
        client=None
        def call(cmd,mode='gate',point='',expected=0):
            nonlocal client
            if client is None:
                wrapper="import sys,json;sys.path.insert(0,sys.argv[1]);from qualify_live import role;exec('for line in sys.stdin:\\n mode,point,cmd=json.loads(line);role(sys.argv[2],mode,point,cmd)')"
                client=subprocess.Popen(drop(p.R,'-c',wrapper,code,t),stdin=subprocess.PIPE,stdout=subprocess.PIPE)
            client.stdin.write(q.canon([mode,point,cmd])+b'\n');client.stdin.flush()
            if expected:
                assert client.wait(timeout=15)==expected;client.stdin.close();client.stdout.close();client=None;return None
            raw=client.stdout.readline();assert raw;return json.loads(raw)
        def ok(cmd,mode='gate'):
            v=call(cmd,mode);check(v['ok']);return v['result']
        def reject(cmd,mode='gate'):check(call(cmd,mode)=={'ok':False})
        def state():
            with sqlite3.connect(w) as d:
                v=p.read(d,'head');prev=d.execute('select previous from head').fetchone()[0];blobs=d.execute('select hash,output from blobs order by hash').fetchall();acks=d.execute('select revision,digest from acks order by revision').fetchall();check(d.execute('pragma integrity_check').fetchone()==('ok',));check(all(q.sha(out)==h for h,out in blobs))
            with sqlite3.connect(l) as d:local=p.read(d,'mirror')
            return v,prev,blobs,acks,local
        def equal():
            v,prev,blobs,acks,local=state();check(prev is None and v==local);check(len(acks)==v['revision']);return v,blobs
        def save(name):shutil.copyfile(l,t/(name+'l'));shutil.copyfile(w,t/(name+'w'))
        def restore(name):shutil.copyfile(t/(name+'l'),l);shutil.copyfile(t/(name+'w'),w)
        save('genesis');server=start_server()
        try:
            check(ok({},'deny')=='denied');check(ok(A)['status']=='acknowledged');check(ok(get(A))['output']==A['output']);check(ok(A)['revision']==1);v,blobs=equal();check(len(blobs)==1)
            wrong=bytearray(base64.b64decode(A['output']));wrong[8:16]=bytes(8);bad={**A,'output':base64.b64encode(wrong).decode()};rec=json.loads(A['receipt']['payload']);bad['receipt']=q.sign(a,b'output',{**rec,'output':q.sha(wrong)})
            reject(bad);reject({**B,'issuer':ips[0]});reject({'op':'prepare','previous':'0'*64,'command':B},'rpc');check(equal()[0]==v)
        finally:stop(server)
        save('one');server=start_server()
        try:
            check(ok(B)['revision']==2);check(ok(C)['revision']==3);v,blobs=equal();check(len(v['entries'])==3 and len(blobs)==2 and sum(len(x[1]) for x in blobs)==327680);reject(extra);check(equal()[0]==v)
        finally:stop(server)
        save('three')
        for name,cmd,rev in [('one',B,2),('three',Q,4)]:
            for point in ('before-prepare','after-prepare','after-local','after-ack'):
                restore(name);server=start_server()
                try:
                    call(cmd,point=point,expected=23);v,prev,blobs,acks,local=state();status=ok(dict(op='lookup',id=oid(cmd)),'rpc')['status'];check(status=={'before-prepare':'unknown','after-prepare':'prepared','after-local':'prepared','after-ack':'acknowledged'}[point]);check(v['revision']==rev-(point=='before-prepare'))
                finally:stop(server)
                server=start_server()
                try:
                    if prev is not None:
                        shutil.copyfile(l,t/'saved');shutil.copyfile(t/'genesisl',l);reject(dict(op='head'));shutil.copyfile(t/'saved',l)
                    check(ok(cmd)['revision']==rev);v,blobs=equal();check(ok(dict(op='lookup',id=oid(cmd)),'rpc')['status']=='acknowledged');check(ok(dict(op='ack',revision=1,digest=v['journal'][1]['previous']),'rpc')=='acknowledged');reject(dict(op='ack',revision=1,digest='0'*64),'rpc')
                    shutil.copyfile(l,t/'saved');shutil.copyfile(t/(name+'l'),l);reject(dict(op='head'));shutil.copyfile(t/'saved',l);check(equal()[0]==v)
                    if cmd==Q:reject(get(A));reject(get(C));check(ok(get(B))['output']==B['output']);check(len(blobs)==2 and len(v['entries'])==3)
                    else:check(ok(get(A))['output']==ok(get(B))['output']);check(len(blobs)==1)
                    faults.append(dict(operation=cmd['op'],point=point,interrupted=status,revision=rev,metadata_bytes=len(q.canon(v)),blob_bytes=sum(len(x[1]) for x in blobs)))
                finally:stop(server)
        # Final independently check retained evidence, signature and oracle after all recovery.
        v,blobs=equal();stored=dict(blobs);check(len(v['quarantine'])==1)
        for e in v['entries'].values():
            x=q.check(rp,b'request',e['request']);g=q.graph(x['n']);out=stored[e['hash']];check(q.reuse(e['request'],g,rp,e['issuer'],rt,e['receipt'],out)==q.oracle(g,x['source']))
        if client is not None:client.stdin.close();client.stdout.close();check(client.wait(timeout=10)==0)
        shutil.copyfile(w,P/'final-witness.db');shutil.copyfile(l,P/'final-receiver.db')
    out=dict(checks=checks,crash_cases=faults,final_revision=v['revision'],entries=len(v['entries']),unique_blobs=len(blobs),blob_bytes=sum(len(x[1]) for x in blobs),metadata_bytes=len(q.canon(v)),config=cfg,elapsed_seconds=time.perf_counter()-start);(P/'results.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2))
if __name__=='__main__':main()
