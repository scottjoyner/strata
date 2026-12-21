"""Compact checkpoint qualification with separate Linux identities and interrupted commits."""
import base64,json,os,pathlib,shutil,socket,sqlite3,subprocess,sys,tempfile,time,zipfile
import checkpoint as p
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
P=pathlib.Path(__file__).resolve().parent
PIN='fafd0d63b6219de3f07c295cfe1e056152dfd05c6378cc37f2ff60461630e602'

def role(base,mode,point,cmd):
    b=pathlib.Path(base);s=b/'rpc.sock';l=b/'receiver/local.db';assert os.getuid()==os.geteuid()==os.getgid()==os.getegid()==p.R and not os.getgroups()
    proc=dict(x.split(':',1) for x in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in x);assert proc['NoNewPrivs'].strip()=='1' and all(int(proc[k],16)==0 for k in ('CapEff','CapPrm','CapBnd','CapInh','CapAmb'))
    try:
        if mode=='deny':
            for f in (b/'witness',b/'witness/state.db'):
                try:os.open(f,os.O_RDONLY)
                except PermissionError:pass
                else:raise AssertionError('witness accessible')
            v='denied'
        elif mode=='rpc':v=p.rpc(s,cmd)
        else:v=p.gate(l,s,cmd,lambda n:os._exit(23) if n==point else None)
        print(json.dumps(dict(ok=True,result=v)),flush=True)
    except (ValueError,KeyError,TypeError,OSError,sqlite3.Error):print(json.dumps(dict(ok=False)),flush=True)

def main():
    assert os.geteuid()==0 and q.filehash(P/'parent.zip')==PIN
    with zipfile.ZipFile(P/'parent.zip') as z:
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,n=line.split('  ',1);assert q.sha(z.read(n))==h
    start=time.perf_counter();checks=0;faults=[]
    def check(x):
        nonlocal checks
        assert x;checks+=1
    root=Ed25519PrivateKey.generate();a,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate();rp=q.public(root);ips=[q.public(a),q.public(b)];rt=p.digest([q.runtime(),q.filehash(p.__file__)]);cfg=dict(root=rp,issuers=ips,runtime=rt,scope=p.digest([rp,ips,rt]),sizes=[128],max_entries=41,max_bytes=40960)
    g=q.graph(128)
    def make(s,k):
        req=q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(g),n=128,source=s,runtime=rt));out,ns=q.timed(lambda:q.fresh(req,g,rp,rt));check(out==q.oracle(g,s));rec=q.sign(k,b'output',dict(request=p.digest(req),output=q.sha(out),bytes=len(out),fresh_ns=ns,runtime=rt));return dict(op='put',request=req,receipt=rec,issuer=q.public(k),output=base64.b64encode(out).decode())
    population=[make(i,a) for i in range(40)];dup=make(0,b);extra=make(40,b);Q=dict(op='quarantine',command=q.sign(root,b'live-quarantine',dict(issuer=ips[0],sequence=1,scope=cfg['scope'])))
    def oid(c):return p.digest(p.intent(c)[0])
    def get(c):return dict(op='get',id=p.digest([c['request'],c['issuer']]))
    with tempfile.TemporaryDirectory(prefix='89f15c-') as td:
        t=pathlib.Path(td);t.chmod(0o755);code=t/'code';code.mkdir()
        for n in ('checkpoint.py','qualify_checkpoint.py','protected_live.py','qualify.py','live.py'):shutil.copyfile(P/n,code/n);(code/n).chmod(0o444)
        for name,uid in [('receiver',p.R),('witness',p.W)]:d=t/name;d.mkdir(mode=0o700);os.chown(d,uid,uid)
        l=t/'receiver/local.db';w=t/'witness/state.db';sock=t/'rpc.sock';(t/'config.json').write_bytes(q.canon(cfg));p.provision(l,w,cfg)
        for f,uid in [(l,p.R),(w,p.W)]:os.chown(f,uid,uid);f.chmod(0o600)
        def drop(uid,*args):return ['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,'-B','-I',*map(str,args)]
        def server():
            s=socket.socket(socket.AF_UNIX);s.bind(str(sock));os.chown(sock,0,p.R);sock.chmod(0o660);s.listen(8)
            wrap="import sys,json,pathlib;sys.path.insert(0,sys.argv[1]);import checkpoint as p;p.serve(sys.argv[2],int(sys.argv[3]),json.loads(pathlib.Path(sys.argv[4]).read_text()))"
            proc=subprocess.Popen(drop(p.W,'-c',wrap,code,w,s.fileno(),t/'config.json'),pass_fds=(s.fileno(),),cwd=t/'witness');s.close();return proc
        def stop(proc):proc.terminate();proc.wait(timeout=5);sock.unlink()
        client=None
        def call(cmd,mode='gate',point='',expected=0):
            nonlocal client
            if client is None:
                wrap="import sys,json;sys.path.insert(0,sys.argv[1]);from qualify_checkpoint import role;exec('for line in sys.stdin:\\n mode,point,cmd=json.loads(line);role(sys.argv[2],mode,point,cmd)')"
                client=subprocess.Popen(drop(p.R,'-c',wrap,code,t),stdin=subprocess.PIPE,stdout=subprocess.PIPE)
            client.stdin.write(q.canon([mode,point,cmd])+b'\n');client.stdin.flush()
            if expected:
                assert client.wait(timeout=15)==expected;client.stdin.close();client.stdout.close();client=None;return
            raw=client.stdout.readline();assert raw;return json.loads(raw)
        def ok(cmd,mode='gate'):
            v=call(cmd,mode);check(v['ok']);return v['result']
        def reject(cmd,mode='gate'):check(call(cmd,mode)=={'ok':False})
        def state():
            with sqlite3.connect(w) as d:
                v=p.read(d,'head');prev=d.execute('select previous from head').fetchone()[0];ops=d.execute('select id,revision,command,checkpoint from operations order by revision').fetchall();acks=d.execute('select revision,digest from acks order by revision').fetchall();blobs=d.execute('select hash,output from blobs order by hash').fetchall();check(d.execute('pragma integrity_check').fetchone()==('ok',));check(all(q.sha(out)==h for h,out in blobs))
            with sqlite3.connect(l) as d:local=p.read(d,'mirror')
            return v,prev,ops,acks,blobs,local
        def equal():
            v,prev,ops,acks,blobs,local=state();check(prev is None and v==local);check(len(acks)==len(ops)==v['revision']);check(len(q.canon(v))<=p.CAP);return v,ops,acks,blobs
        def save(name):shutil.copyfile(l,t/(name+'l'));shutil.copyfile(w,t/(name+'w'))
        def restore(name):shutil.copyfile(t/(name+'l'),l);shutil.copyfile(t/(name+'w'),w)
        save('genesis');srv=server()
        try:
            check(ok({},'deny')=='denied')
            for i,c in enumerate(population,1):check(ok(c)['revision']==i)
            v,ops,acks,blobs=equal();check(v['entries']==40 and v['bytes']==40960 and len(blobs)==40)
            check(ok(population[0])['revision']==1);check(ok(get(population[0]))['output']==population[0]['output'])
            wrong=bytearray(base64.b64decode(dup['output']));wrong[8:16]=bytes(8);bad={**dup,'output':base64.b64encode(wrong).decode()};bad['receipt']=q.sign(b,b'output',{**json.loads(dup['receipt']['payload']),'output':q.sha(wrong)});reject(bad);reject(extra);check(equal()[0]==v)
        finally:stop(srv)
        save('forty');srv=server()
        try:check(ok(dup)['revision']==41);check(equal()[0]['bytes']==40960);reject(extra)
        finally:stop(srv)
        save('fortyone')
        for name,cmd,rev in [('forty',dup,41),('fortyone',Q,42)]:
            for point in ('before-prepare','after-prepare','after-local','after-ack'):
                restore(name);srv=server()
                try:
                    call(cmd,point=point,expected=23);v,prev,ops,acks,blobs,local=state();status=ok(dict(op='lookup',id=oid(cmd)),'rpc')['status'];check(status=={'before-prepare':'unknown','after-prepare':'prepared','after-local':'prepared','after-ack':'acknowledged'}[point]);check(v['revision']==rev-(point=='before-prepare'))
                finally:stop(srv)
                srv=server()
                try:
                    if prev is not None:
                        shutil.copyfile(l,t/'saved');shutil.copyfile(t/'genesisl',l);reject(dict(op='head'));shutil.copyfile(t/'saved',l)
                    check(ok(cmd)['revision']==rev);v,ops,acks,blobs=equal();check(ok(dict(op='lookup',id=oid(population[0])),'rpc')['revision']==1);check(ok(dict(op='ack',revision=1,digest=acks[0][1]),'rpc')=='acknowledged');reject(dict(op='ack',revision=1,digest='0'*64),'rpc');check(ok(dict(op='lookup',id=oid(cmd)),'rpc')['status']=='acknowledged')
                    shutil.copyfile(l,t/'saved');shutil.copyfile(t/(name+'l'),l);reject(dict(op='head'));shutil.copyfile(t/'saved',l);check(equal()[0]==v)
                    check(ok(get(dup))['output']==dup['output']);check(len(blobs)==40 and v['entries']==41)
                    if cmd==Q:reject(get(population[0]));reject(get(population[-1]));check(v['quarantined']==1)
                    faults.append(dict(operation=cmd['op'],point=point,interrupted=status,revision=rev,checkpoint_bytes=len(q.canon(v)),blob_bytes=v['bytes']))
                finally:stop(srv)
        v,ops,acks,blobs=equal();check(v['revision']==42 and v['entries']==41 and v['quarantined']==1)
        if client is not None:client.stdin.close();client.stdout.close();check(client.wait(timeout=10)==0)
        shutil.copyfile(w,P/'final-witness.db');shutil.copyfile(l,P/'final-receiver.db')
    out=dict(checks=checks,crash_cases=faults,final=v,checkpoint_bytes=len(q.canon(v)),config=cfg,elapsed_seconds=time.perf_counter()-start);(P/'results.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2))
if __name__=='__main__':main()
