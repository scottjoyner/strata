"""Disposable Linux experiment. Root supervisor is trusted, not tested as adversary."""
import hashlib,json,os,pathlib,shutil,socket,sqlite3,subprocess,sys,tempfile,time,zipfile
from anchor import provision,connect,digest
from witness import Gate,rpc,RECEIVER,WITNESS
from ingest import request_id
P=pathlib.Path(__file__).resolve().parent
CLIENT=65533
PIN='7edf1b19035e5ce350fe24527b44be5b32225293501aaa88254cb7c3b692ce3d'

def ids(uid):
    assert os.getuid()==os.geteuid()==os.getgid()==os.getegid()==uid and not os.getgroups()
    s=dict(l.split(':',1) for l in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in l)
    assert s['NoNewPrivs'].strip()=='1' and all(int(s[k],16)==0 for k in ('CapEff','CapPrm','CapBnd','CapAmb','CapInh'))

def drop(uid,*a):
    return ['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,'-B',*map(str,a)]

def role(base,mode):
    p=pathlib.Path(base);l=p/'receiver/local.db';w=p/'witness/head.db';sock=p/'rpc.sock';code=p/'code';e=json.loads((code/'public_evidence.json').read_text());cfg=e['config'];a,b=e['issuers'];c=e['controls'];checks=0
    def check(x):
        nonlocal checks
        assert x;checks+=1
    def reject(fn,errors=(ValueError,OSError,sqlite3.Error)):
        try:fn()
        except errors:check(True)
        else:raise AssertionError('unexpected acceptance')
    def submit(g,op,cert):return g.call(op,cert['payload'].encode(),bytes.fromhex(cert['signature']))
    ids(CLIENT if mode=='client' else RECEIVER)
    if mode=='client':
        for fn in (lambda:w.read_bytes(),lambda:os.open(w,os.O_WRONLY),lambda:rpc(sock,{'op':'head'}),lambda:l.read_bytes()):reject(fn,(PermissionError,))
    elif mode=='replay':
        for fn in (lambda:w.read_bytes(),lambda:os.open(w,os.O_WRONLY),w.unlink,lambda:(w.parent/'head.db-journal').touch(),lambda:list(w.parent.iterdir()),lambda:w.parent.rename(p/'renamed')):reject(fn,(PermissionError,))
        g=Gate(l,sock,cfg);check(rpc(sock,{'op':'head'})[0]==0);shutil.copyfile(l,l.parent/'genesis');seen=0
        with zipfile.ZipFile(code/'parent89f3.zip') as z:trials=json.loads(z.read('trials.json'))
        for i,t in enumerate(trials):
            x=t['arms']['explore'];old=rpc(sock,{'op':'head'})[0];check(g.call('decide',request_id(i),t['scale'],x['hits'])==x['plan']);check(rpc(sock,{'op':'head'})[0]==old+(x['plan']=='probe'))
            if str(i) in a['certificates']:
                if seen==3:shutil.copyfile(l,l.parent/'pre-rotate');submit(g,'control',c[0])
                submit(g,'accept',(a if seen<3 else b)['certificates'][str(i)]);seen+=1
            check(sum(g.call('status')['budget'].values())==x['budget_spent'])
        shutil.copyfile(l,l.parent/'pre-revoke');submit(g,'control',c[1]);check(seen==6);check(g.call('status')==json.loads((code/'results.json').read_text())['final_state']);head=rpc(sock,{'op':'head'});check(head[0]==14)
        for cmd in (dict(op='cas',revision=13,old=head[1],new='1'*64),dict(op='cas',revision=14,old='0'*64,new='1'*64),dict(op='cas',revision=14,old=head[1],new=head[1]),dict(op='reset'),dict(op='cas',revision=True,old=head[1],new='1'*64)):
            reject(lambda:rpc(sock,cmd));check(rpc(sock,{'op':'head'})==head)
        shutil.copyfile(l,l.parent/'latest')
    elif mode=='stale':
        reject(lambda:Gate(l,sock,cfg));check(rpc(sock,{'op':'head'})[0]==14)
    elif mode=='current':
        check(Gate(l,sock,cfg).call('status')==json.loads((code/'results.json').read_text())['final_state']);check(rpc(sock,{'op':'head'})[0]==14)
    elif mode=='offline':reject(lambda:Gate(l,sock,cfg))
    elif mode=='crash':
        g=Gate(l,sock,cfg,lambda:os._exit(23));submit(g,'control',c[2]);raise AssertionError('expected exit')
    elif mode=='diverged':reject(lambda:Gate(l,sock,cfg));check(rpc(sock,{'op':'head'})[0]==15)
    else:raise ValueError(mode)
    print(json.dumps(dict(mode=mode,checks=checks)))

def main(parent):
    assert os.geteuid()==0 and sys.platform=='linux' and shutil.which('setpriv')
    assert hashlib.sha256(pathlib.Path(parent).read_bytes()).hexdigest()==PIN
    start=time.perf_counter();results=[]
    with tempfile.TemporaryDirectory(prefix='89f12b-') as tmp:
        p=pathlib.Path(tmp);p.chmod(0o755);code=p/'code';code.mkdir()
        with zipfile.ZipFile(parent) as z:
            for line in z.read('SHA256SUMS').decode().splitlines():
                h,n=line.split('  ',1);assert hashlib.sha256(z.read(n)).hexdigest()==h
            (code/'anchor.py').write_bytes(z.read('anchor.py'));(code/'prior.zip').write_bytes(z.read('parent89f10.zip'))
        with zipfile.ZipFile(code/'prior.zip') as z:
            for line in z.read('SHA256SUMS').decode().splitlines():
                h,n=line.split('  ',1);assert hashlib.sha256(z.read(n)).hexdigest()==h
            z.extractall(code)
        (code/'prior.zip').unlink()
        for name in ('witness.py','qualify.py'):shutil.copyfile(P/name,code/name)
        for f in code.iterdir():f.chmod(0o444)
        code.chmod(0o555)
        for name,uid in [('receiver',RECEIVER),('witness',WITNESS)]:
            d=p/name;d.mkdir(mode=0o700);os.chown(d,uid,uid)
        l=p/'receiver/local.db';w=p/'witness/head.db';sock=p/'rpc.sock';cfg=json.loads((code/'public_evidence.json').read_text())['config'];provision(l,w,cfg)
        for f,uid in [(l,RECEIVER),(w,WITNESS)]:os.chown(f,uid,uid);f.chmod(0o600)
        def start_server():
            s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.bind(str(sock));os.chown(sock,0,RECEIVER);sock.chmod(0o660);s.listen(8)
            wrapper='import sys;sys.path.insert(0,sys.argv[1]);from qualify import ids;ids(int(sys.argv[2]));from witness import serve;serve(sys.argv[3],int(sys.argv[4]))'
            proc=subprocess.Popen(drop(WITNESS,'-I','-c',wrapper,code,WITNESS,w,s.fileno()),pass_fds=(s.fileno(),),cwd=p/'witness');s.close();return proc
        def stop(proc):proc.terminate();proc.wait(timeout=5);sock.unlink()
        def run(mode,uid=RECEIVER,expected=0):
            wrapper='import sys;sys.path.insert(0,sys.argv[1]);from qualify import role;role(sys.argv[2],sys.argv[3])'
            r=subprocess.run(drop(uid,'-I','-c',wrapper,code,p,mode),capture_output=True,text=True,timeout=20)
            assert r.returncode==expected,(mode,r.stderr,r.stdout,r.returncode)
            if expected==0:results.append(json.loads(r.stdout))
        proc=start_server()
        try:
            run('client',CLIENT);run('replay')
            # Privileged supervisor simulates a receiver-only restore; witness file untouched.
            for name in ('genesis','pre-rotate','pre-revoke'):
                shutil.copyfile(l.parent/name,l);run('stale')
            shutil.copyfile(l.parent/'latest',l);run('current')
            # Give client access to socket pathname temporarily to test peer credentials independently of DAC.
            sock.chmod(0o666)
            r=subprocess.run(drop(CLIENT,'-I','-c','import sys;sys.path.insert(0,sys.argv[1]);from witness import rpc;rpc(sys.argv[2],{"op":"head"})',code,sock),capture_output=True,text=True,timeout=5)
            assert r.returncode!=0 and 'witness rejected' in r.stderr;results.append(dict(mode='peer-credential',checks=1));sock.chmod(0o660)
        finally:stop(proc)
        run('offline');proc=start_server()
        try:
            run('current');run('crash',expected=23);run('diverged')
            with sqlite3.connect(w) as d:assert d.execute('SELECT revision FROM head').fetchone()==(15,) and d.execute('pragma integrity_check').fetchone()==('ok',)
            with sqlite3.connect(l) as d:assert d.execute('SELECT seq,active FROM lifecycle').fetchone()==(2,None) and d.execute('pragma integrity_check').fetchone()==('ok',)
        finally:stop(proc)
    result=dict(checks=sum(r['checks'] for r in results),cases=results,decisions=40,observations=6,rollback_snapshots=3,final_replay_revision=14,post_crash_witness_revision=15,post_crash_local_lifecycle=2,crash_exit=23,elapsed_seconds=time.perf_counter()-start)
    print(json.dumps(result,indent=2));(P/'results.json').write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main(sys.argv[1])
