"""Controlled local live-CAS contention, using the unmodified 89F.15 witness."""
import base64,json,os,pathlib,shutil,socket,sqlite3,subprocess,sys,tempfile,time
import protected_live as p
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
P=pathlib.Path(__file__).resolve().parent

def waitfile(path,proc=None):
    end=time.monotonic()+10
    while not path.exists():
        if proc is not None and proc.poll() is not None:raise RuntimeError(proc.communicate())
        if time.monotonic()>end:raise TimeoutError(str(path))
        time.sleep(.005)

def role(base,name,command,point,crash):
    b=pathlib.Path(base);r=b/'receiver';assert os.getuid()==os.geteuid()==os.getgid()==p.R and not os.getgroups()
    status=dict(x.split(':',1) for x in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in x)
    assert status['NoNewPrivs'].strip()=='1' and all(int(status[k],16)==0 for k in ('CapEff','CapPrm','CapBnd','CapInh','CapAmb'))
    cmd=json.loads((b/(command+'.json')).read_text())
    original=p.connect
    def traced(path):
        d=original(path)
        def trace(sql):
            if sql=='BEGIN IMMEDIATE':(r/(name+'-begin')).touch()
        d.set_trace_callback(trace);return d
    p.connect=traced
    def hook(n):
        if n==point:
            (r/(name+'-ready')).touch();waitfile(r/(name+'-release'))
            if crash=='yes':os._exit(23)
    try:result=p.gate(r/'local.db',b/'rpc.sock',cmd,hook);reply=dict(ok=True,result=result)
    except (ValueError,KeyError,TypeError,OSError,sqlite3.Error):reply=dict(ok=False)
    print(json.dumps(reply),flush=True)

def main():
    assert os.geteuid()==0;start=time.perf_counter();root=Ed25519PrivateKey.generate();keys=[Ed25519PrivateKey.generate() for _ in range(2)];rp=q.public(root);ips=[q.public(k) for k in keys];rt=p.digest([q.runtime(),q.filehash(p.__file__)]);cfg=dict(root=rp,issuers=ips,runtime=rt,scope=p.digest([rp,ips,rt]),sizes=[8192],max_entries=3,max_bytes=131072)
    def put(s,k):
        g=q.graph(8192);req=q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(g),n=8192,source=s,runtime=rt));out,ns=q.timed(lambda:q.fresh(req,g,rp,rt));assert out==q.oracle(g,s);rec=q.sign(k,b'output',dict(request=p.digest(req),output=q.sha(out),bytes=len(out),fresh_ns=ns,runtime=rt));return dict(op='put',request=req,receipt=rec,issuer=q.public(k),output=base64.b64encode(out).decode())
    commands=dict(A=put(11,keys[0]),B=put(11,keys[1]),C=put(19,keys[0]));commands['Q']=dict(op='quarantine',command=q.sign(root,b'live-quarantine',dict(issuer=ips[0],sequence=1,scope=cfg['scope'])))
    with tempfile.TemporaryDirectory(prefix='89f15b-') as td:
        b=pathlib.Path(td);b.chmod(0o755);code=b/'code';code.mkdir()
        for n in ('race_live.py','protected_live.py','qualify.py','live.py'):shutil.copyfile(P/n,code/n);(code/n).chmod(0o444)
        for n,uid in [('receiver',p.R),('witness',p.W)]:d=b/n;d.mkdir(mode=0o700);os.chown(d,uid,uid)
        r=b/'receiver';l=r/'local.db';w=b/'witness/state.db';sock=b/'rpc.sock';(b/'config.json').write_bytes(q.canon(cfg));p.provision(l,w,cfg)
        for n,cmd in commands.items():(b/(n+'.json')).write_bytes(q.canon(cmd))
        for n in ('A','B','C'):(b/('get'+n+'.json')).write_bytes(q.canon(dict(op='get',id=p.digest([commands[n]['request'],commands[n]['issuer']]))))
        for f,uid in [(l,p.R),(w,p.W)]:os.chown(f,uid,uid);f.chmod(0o600)
        def drop(uid,*args):return ['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,'-I','-B',*map(str,args)]
        def server():
            s=socket.socket(socket.AF_UNIX);s.bind(str(sock));os.chown(sock,0,p.R);sock.chmod(0o660);s.listen(8)
            wrap="import sys,json,pathlib;sys.path.insert(0,sys.argv[1]);import protected_live as p;p.serve(sys.argv[2],int(sys.argv[3]),json.loads(pathlib.Path(sys.argv[4]).read_text()))"
            proc=subprocess.Popen(drop(p.W,'-c',wrap,code,w,s.fileno(),b/'config.json'),pass_fds=(s.fileno(),));s.close();return proc
        def stop(proc):proc.terminate();proc.wait(timeout=5);sock.unlink()
        def launch(name,cmd,point='',crash='no'):
            wrap='import sys;sys.path.insert(0,sys.argv[1]);from race_live import role;role(*sys.argv[2:])'
            return subprocess.Popen(drop(p.R,'-c',wrap,code,b,name,cmd,point,crash),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        def finish(proc,expected=0):
            out,err=proc.communicate(timeout=15);assert proc.returncode==expected,(out,err,proc.returncode);return json.loads(out) if not expected else dict(exit=expected)
        def state():
            with sqlite3.connect(w) as d,sqlite3.connect(l) as local:
                v=p.read(d,'head');assert p.read(local,'mirror')==v and d.execute('select previous from head').fetchone()==(None,)
                assert d.execute('pragma integrity_check').fetchone()==local.execute('pragma integrity_check').fetchone()==('ok',)
                blobs=dict(d.execute('select hash,output from blobs'));acks=dict(d.execute('select revision,digest from acks'));assert set(blobs)=={e['hash'] for e in v['entries'].values()} and all(q.sha(out)==h for h,out in blobs.items());assert sorted(acks)==list(range(1,v['revision']+1)) and acks[v['revision']]==p.digest(v)
                return dict(value=v,blobs={h:len(out) for h,out in blobs.items()},acks=acks)
        srv=server()
        try:
            for cmd in ('A','B'):assert finish(launch('seed',cmd))['ok']
            base=state();assert base['value']['revision']==2
        finally:stop(srv)
        shutil.copyfile(l,b/'local-base');shutil.copyfile(w,b/'witness-base')
        # Exact sequential reference generated directly with the same trusted policy.
        refs={}
        for order in ('CQ','QC','CC'):
            ref=b/(order+'.db');shutil.copyfile(w,ref)
            with sqlite3.connect(ref) as d:
                v=p.read(d,'head');replies=[]
                for n in order:
                    cmd,out=p.intent(commands[n]);oid=p.digest(cmd);prior=p.lookup(d,v,oid)
                    if prior['status']=='acknowledged':replies.append(True);continue
                    try:
                        d.execute('BEGIN IMMEDIATE');new=p.transition(d,cfg,v,cmd,out);d.execute('UPDATE head SET value=?,previous=NULL',(q.canon(new).decode(),));d.execute('INSERT INTO acks VALUES(?,?)',(new['revision'],p.digest(new)));d.commit();v=new;replies.append(True)
                    except ValueError:d.rollback();replies.append(False)
                refs[order]=(v,replies)
        cases=[('CQ','before-prepare','normal'),('QC','before-prepare','normal'),('CC','before-prepare','normal'),('CQ','after-prepare','crash'),('QC','after-prepare','crash'),('CQ','after-local','newer-pending'),('CQ','after-local','normal')];results=[]
        if len(sys.argv)>1:cases=cases[int(sys.argv[1]):int(sys.argv[2])]
        for order,point,mode in cases:
            shutil.copyfile(b/'local-base',l);shutil.copyfile(b/'witness-base',w)
            for f in r.glob('*-*'):f.unlink()
            srv=server();procs=[]
            try:
                x=launch('first',order[0],point,'yes' if mode=='crash' else 'no');procs.append(x);waitfile(r/'first-ready',x)
                y=launch('second',order[1],'after-prepare' if mode=='newer-pending' else '');procs.append(y);waitfile(r/'second-begin',y)
                if point!='after-local':
                    time.sleep(.03);assert y.poll() is None;(r/'first-release').touch();xr=finish(x,23 if mode=='crash' else 0);yr=finish(y)
                elif mode=='newer-pending':
                    waitfile(r/'second-ready',y)
                    with sqlite3.connect(w) as d:pending=d.execute('select previous from head').fetchone()[0];assert pending is not None
                    (r/'first-release').touch();xr=finish(x);assert xr['ok']
                    with sqlite3.connect(w) as d:assert d.execute('select previous from head').fetchone()==(pending,)
                    (r/'second-release').touch();yr=finish(y)
                else:yr=finish(y);(r/'first-release').touch();xr=finish(x)
                v=state();want,replies=refs[order];assert v['value']==want and yr['ok']==replies[1]
                if mode!='crash':assert xr['ok']==replies[0]
                assert finish(launch('verify','getB'))['ok'];assert finish(launch('verify','getA'))['ok']==('Q' not in order);assert finish(launch('verify','getC'))['ok']==('Q' not in order)
                assert state()==v;print('PASS',order,point,mode,flush=True);results.append(dict(order=order,point=point,mode=mode,revision=want['revision'],entries=len(want['entries']),blob_bytes=sum(v['blobs'].values()),first=xr,second=yr,exact_sequential_state=True))
            finally:
                for proc in procs:
                    if proc.poll() is None:proc.kill();proc.communicate()
                stop(srv)
        shutil.copyfile(w,P/'final-witness.db');shutil.copyfile(l,P/'final-receiver.db')
    result=dict(cases=results,exact_matches=len(results),config=cfg,elapsed_seconds=time.perf_counter()-start);(P/'results.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
