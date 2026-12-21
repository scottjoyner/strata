"""Disposable separate-UID recovery test, no fleet writes."""
import hashlib,json,os,pathlib,shutil,socket,sqlite3,subprocess,sys,tempfile,time,zipfile
from anchor import provision,connect,digest
from semantic import Gate,rpc,RECEIVER,WITNESS,provision_semantic,image,replay
from ingest import canon,sha
from ingest import request_id
P=pathlib.Path(__file__).resolve().parent
PIN='a81ad9cd153dc5ffe66c50a85a629fbf22efa5d937bc891c8922a93744cb0a40'


def ids(uid):
    assert os.getuid()==os.geteuid()==os.getgid()==os.getegid()==uid and not os.getgroups()
    s=dict(l.split(':',1) for l in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in l)
    assert s['NoNewPrivs'].strip()=='1' and all(int(s[k],16)==0 for k in ('CapEff','CapPrm','CapBnd','CapAmb','CapInh'))


def drop(uid,*a):
    return ['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,'-B',*map(str,a)]


def role(base,mode):
    p=pathlib.Path(base);l=p/'receiver/local.db';sock=p/'rpc.sock';code=p/'code';e=json.loads((code/'public_evidence.json').read_text());cfg=e['config'];a,b=e['issuers'];c=e['controls'];checks=0
    ids(RECEIVER)
    def check(x):
        nonlocal checks
        assert x;checks+=1
    def reject(fn):
        try:fn()
        except (ValueError,OSError,sqlite3.Error):check(True)
        else:raise AssertionError('unexpected acceptance')
    def submit(g,op,cert):return g.call(op,cert['payload'].encode(),bytes.fromhex(cert['signature']))
    def head():return rpc(sock,{'op':'head'})
    if mode=='replay':
        g=Gate(l,sock,cfg);check(head()['revision']==0);seen=0
        with zipfile.ZipFile(code/'parent89f3.zip') as z:trials=json.loads(z.read('trials.json'))
        for i,t in enumerate(trials):
            x=t['arms']['explore'];old=head()['revision'];check(g.call('decide',request_id(i),t['scale'],x['hits'])==x['plan']);check(head()['revision']==old+(x['plan']=='probe'))
            if str(i) in a['certificates']:
                if seen==3:submit(g,'control',c[0])
                submit(g,'accept',(a if seen<3 else b)['certificates'][str(i)]);seen+=1
            check(sum(g.call('status')['budget'].values())==x['budget_spent']);check(head()['pending'] is None)
        submit(g,'control',c[1]);check(seen==6);check(g.call('status')==json.loads((code/'results.json').read_text())['final_state']);check(head()['revision']==14);check(head()['pending'] is None)
        h=head();reject(lambda:rpc(sock,dict(op='prepare',revision=14,old=h['digest'],new='1'*64,image=[])));reject(lambda:rpc(sock,dict(op='ack',revision=13,digest=h['digest'])));check(head()==h)
            # Receiver is authorized at the socket, but proposed state is not trusted.
        with connect(l) as d:current=image(d)
        intent=['control',c[2]['payload'],c[2]['signature']]
        candidate=replay(cfg,current,h['digest'],intent)
        import copy
        def attempt(value,cmd):
            reject(lambda:rpc(sock,dict(op='prepare',revision=h['revision'],old=h['digest'],new=sha(canon(value)),image=value,intent=cmd)));check(head()==h)
        for table,mutation in [('probes','cost'),('probes','delete'),('lifecycle','active'),('issuers','delete'),('lifecycle_audit','delete')]:
            bad=copy.deepcopy(candidate);rows=next(r[1] for r in bad[2] if r[0]==table)
            if mutation=='cost':rows[0][4]+=1
            elif mutation=='active':rows[0][3]=a['public']
            else:rows.pop(0)
            attempt(bad,intent)
        attempt(candidate,['control',c[2]['payload'],'00'*64])
        attempt(candidate,['control',c[0]['payload'],c[0]['signature']])
        attempt(candidate,['decide',request_id(99),32,0])
        attempt(candidate,['observe'])
        attempt(candidate,None)
        check(g.call('status')==json.loads((code/'results.json').read_text())['final_state'])
    elif mode.startswith('crash:'):
        target=mode.split(':')[1]
        g=Gate(l,sock,cfg,lambda name:os._exit(23) if name==target else None)
        submit(g,'control',c[2]);raise AssertionError('fault did not fire')
    elif mode=='stale':
        reject(lambda:Gate(l,sock,cfg))
    elif mode=='recover':
        before=head();g=Gate(l,sock,cfg);s=g.call('status');check(head()['revision']==before['revision']);check(head()['pending'] is None)
        if before['revision']==14:
            check(s['sequence']==2 and s['active'] is None);submit(g,'control',c[2]);s=g.call('status')
        check(s['sequence']==3 and s['active']==json.loads(c[2]['payload'])['new']);check(s['budget']=={'observed':6});check(len(s['audit'])==9);check(head()['revision']==15);check(head()['pending'] is None)
        reject(lambda:submit(g,'control',c[2]));check(Gate(l,sock,cfg).call('status')==s)
    else:raise ValueError(mode)
    print(json.dumps(dict(mode=mode,checks=checks)))


def main(parent):
    assert os.geteuid()==0 and sys.platform=='linux' and shutil.which('setpriv')
    assert hashlib.sha256(pathlib.Path(parent).read_bytes()).hexdigest()==PIN
    start=time.perf_counter();results=[];faults=[]
    def verified(z):
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,n=line.split('  ',1);assert hashlib.sha256(z.read(n)).hexdigest()==h
    import io
    with tempfile.TemporaryDirectory(prefix='89f12c-') as tmp:
        p=pathlib.Path(tmp);p.chmod(0o755);code=p/'code';code.mkdir()
        with zipfile.ZipFile(parent) as z:
            verified(z)
            (code/'recovery.py').write_bytes(z.read('recovery.py'))
            with zipfile.ZipFile(io.BytesIO(z.read('parent89f12b.zip'))) as b:
                verified(b);nested=b.read('parent89f12.zip')
            with zipfile.ZipFile(io.BytesIO(nested)) as q:
                verified(q);(code/'anchor.py').write_bytes(q.read('anchor.py'))
                with zipfile.ZipFile(io.BytesIO(q.read('parent89f10.zip'))) as r:verified(r);r.extractall(code)
        for name in ('semantic.py','qualify.py'):shutil.copyfile(P/name,code/name)
        for f in code.iterdir():f.chmod(0o444)
        code.chmod(0o555)
        for name,uid in [('receiver',RECEIVER),('witness',WITNESS)]:
            d=p/name;d.mkdir(mode=0o700);os.chown(d,uid,uid)
        l=p/'receiver/local.db';w=p/'witness/head.db';sock=p/'rpc.sock';cfg=json.loads((code/'public_evidence.json').read_text())['config'];provision(l,w,cfg);provision_semantic(l,w)
        for f,uid in [(l,RECEIVER),(w,WITNESS)]:os.chown(f,uid,uid);f.chmod(0o600)
        genesis=p/'genesis';shutil.copyfile(l,genesis)
        def start_server():
            s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.bind(str(sock));os.chown(sock,0,RECEIVER);sock.chmod(0o660);s.listen(8)
            wrapper="import sys;sys.path.insert(0,sys.argv[1]);from qualify import ids;ids(int(sys.argv[2]));from semantic import serve;import json,pathlib;serve(sys.argv[3],int(sys.argv[4]),json.loads((pathlib.Path(sys.argv[1])/'public_evidence.json').read_text())['config'])"
            proc=subprocess.Popen(drop(WITNESS,'-I','-c',wrapper,code,WITNESS,w,s.fileno()),pass_fds=(s.fileno(),),cwd=p/'witness');s.close();return proc
        def stop(proc):proc.terminate();proc.wait(timeout=5);sock.unlink()
        def run(mode,expected=0):
            wrapper='import sys;sys.path.insert(0,sys.argv[1]);from qualify import role;role(sys.argv[2],sys.argv[3])'
            r=subprocess.run(drop(RECEIVER,'-I','-c',wrapper,code,p,mode),capture_output=True,text=True,timeout=20)
            assert r.returncode==expected,(mode,r.stderr,r.stdout,r.returncode)
            if expected==0:results.append(json.loads(r.stdout))
        def state():
            with sqlite3.connect(w) as d:
                rev,h=d.execute('select revision,digest from head').fetchone();assert sha(canon(json.loads(d.execute('select image from mirror').fetchone()[0])))==h;pending=d.execute('select count(*) from pending').fetchone()[0];assert d.execute('pragma integrity_check').fetchone()==('ok',)
            with sqlite3.connect(l) as d:
                seq=d.execute('select seq from lifecycle').fetchone()[0];match=digest(d)==h;assert d.execute('pragma integrity_check').fetchone()==('ok',)
            return dict(revision=rev,pending=pending,sequence=seq,match=match)
        proc=start_server()
        try:run('replay')
        finally:stop(proc)
        baseline=state();assert baseline==dict(revision=14,pending=0,sequence=2,match=True)
        oldl=p/'baseline-local';oldw=p/'baseline-witness';shutil.copyfile(l,oldl);shutil.copyfile(w,oldw)
        for point,expected in [('before-prepare',(14,0,2,True)),('after-prepare',(15,1,2,False)),('after-local',(15,1,3,True)),('after-ack',(15,0,3,True))]:
            # Independent disposable clones of the same baseline; not recovery by rewinding live witness.
            shutil.copyfile(oldl,l);shutil.copyfile(oldw,w);proc=start_server()
            try:run('crash:'+point,23)
            finally:stop(proc)
            interrupted=state();assert tuple(interrupted.values())==expected,(point,interrupted)
            proc=start_server() # Witness process also restarts before recovery.
            try:
                if interrupted['pending']:
                    saved=p/'interrupted';shutil.copyfile(l,saved);shutil.copyfile(genesis,l);run('stale');shutil.copyfile(saved,l)
                run('recover');final=state();assert final==dict(revision=15,pending=0,sequence=3,match=True)
                shutil.copyfile(l,p/'latest');shutil.copyfile(oldl,l);run('stale');shutil.copyfile(p/'latest',l);run('recover')
            finally:stop(proc)
            faults.append(dict(point=point,interrupted=interrupted,final=final))
    result=dict(semantic_rejections=10,checks=sum(r['checks'] for r in results),decisions=40,observations=6,faults=faults,role_results=results,elapsed_seconds=time.perf_counter()-start)
    print(json.dumps(result,indent=2));(P/'results.json').write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main(sys.argv[1])
