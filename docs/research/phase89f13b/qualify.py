"""Protected quarantine integration, separate Linux UID witness, four crash points."""
import hashlib,io,json,os,pathlib,shutil,socket,sqlite3,subprocess,sys,tempfile,time,zipfile,copy
from protected import Gate,rpc,RECEIVER,WITNESS,provision,image,digest,replay,connect
from ingest import canon,sha,request_id
from lifecycle import ADMIN
from quarantine import QUARANTINE
from certificates import public_bytes,Ed25519PrivateKey
P=pathlib.Path(__file__).resolve().parent
PIN='f24438b4233b0296eb7bc43eff722e5054ac708dc8f6c681e337c54a0994e0d5'

def ids(uid):
    assert os.getuid()==os.geteuid()==os.getgid()==os.getegid()==uid and not os.getgroups()
    s=dict(l.split(':',1) for l in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in l)
    assert s['NoNewPrivs'].strip()=='1' and all(int(s[k],16)==0 for k in ('CapEff','CapPrm','CapBnd','CapAmb','CapInh'))

def drop(uid,*a):
    return ['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,'-I','-B',*map(str,a)]

def role(base,mode):
    ids(RECEIVER);p=pathlib.Path(base);l=p/'receiver/local.db';sock=p/'rpc.sock';code=p/'code';e=json.loads((code/'public_evidence.json').read_text());cfg=e['config'];a,b=e['issuers'];c=e['controls'];checks=0
    def check(x):
        nonlocal checks
        assert x;checks+=1
    def reject(fn):
        try:fn()
        except (ValueError,OSError,sqlite3.Error):check(True)
        else:raise AssertionError('unexpected acceptance')
    def submit(g,op,cert):return g.call(op,cert['payload'].encode(),bytes.fromhex(cert['signature']))
    def head():return rpc(sock,{'op':'head'})
    def choices(g):return [g.call('decide',sha(('q'+str(h)).encode()),128,h) for h in (24,36,48)]
    if mode=='replay':
        g=Gate(l,sock,cfg);check(head()['revision']==0);seen=0
        with zipfile.ZipFile(code/'parent89f3.zip') as z:trials=json.loads(z.read('trials.json'))
        for i,t in enumerate(trials):
            x=t['arms']['explore'];old=head()['revision'];check(g.call('decide',request_id(i),t['scale'],x['hits'])==x['plan']);check(head()['revision']==old+(x['plan']=='probe'))
            if str(i) in a['certificates']:
                if seen==4:submit(g,'control',c[0])
                submit(g,'accept',(a if seen<4 else b)['certificates'][str(i)]);seen+=1
            check(sum(g.call('status')['budget'].values())==x['budget_spent']);check(head()['pending'] is None)
        check(seen==6);check(head()['revision']==13);check(choices(g)==['reuse']*3)
        with connect(l) as d:current=image(d)
        h=head();intent=['quarantine',c[1]['payload'],c[1]['signature']];candidate=replay(cfg,current,h['digest'],intent)
        def attempt(value,cmd):
            reject(lambda:rpc(sock,dict(op='prepare',revision=h['revision'],old=h['digest'],new=sha(canon(value)),image=value,intent=cmd)));check(head()==h)
        for table,action in [('provenance','payload'),('provenance','issuer'),('quarantined','delete'),('quarantined','sig'),('probes','cost')]:
            bad=copy.deepcopy(candidate);rows=next(r[1] for r in bad[2] if r[0]==table)
            if action=='payload':rows[0][2]='00'+rows[0][2]
            elif action=='issuer':rows[0][1]='0'*64
            elif action=='delete':rows.clear()
            elif action=='sig':rows[0][3]='00'*64
            else:rows[0][4]+=1
            attempt(bad,intent)
        attempt(candidate,['quarantine',c[1]['payload'],'00'*64]);attempt(candidate,['control',c[0]['payload'],c[0]['signature']]);attempt(candidate,None)
        check(choices(g)==['reuse']*3)
    elif mode.startswith('crash:'):
        target=mode.split(':')[1];g=Gate(l,sock,cfg,lambda name:os._exit(23) if name==target else None);submit(g,'quarantine',c[1]);raise AssertionError('fault did not fire')
    elif mode=='stale':reject(lambda:Gate(l,sock,cfg))
    elif mode=='recover':
        before=head();g=Gate(l,sock,cfg);s=g.call('status');check(head()['revision']==before['revision']);check(head()['pending'] is None)
        if before['revision']==13:
            check(s['sequence']==1 and s['active']==b['public']);submit(g,'quarantine',c[1]);s=g.call('status')
        check(s['sequence']==2 and s['active'] is None);check(s['budget']=={'observed':6});check(len(s['audit'])==8);check(head()['revision']==14);check(head()['pending'] is None)
        check(choices(g)==['reuse','fresh','fresh']);check(g.call('eligibility')==dict(quarantined=[b['public']],excluded=2,learned=[[128,24]]))
        reject(lambda:submit(g,'quarantine',c[1]));check(Gate(l,sock,cfg).call('status')==s)
    else:raise ValueError(mode)
    print(json.dumps(dict(mode=mode,checks=checks)))

def main(parent):
    assert os.geteuid()==0 and sys.platform=='linux' and shutil.which('setpriv')
    raw=pathlib.Path(parent).read_bytes();assert sha(raw)==PIN
    start=time.perf_counter();results=[];faults=[]
    def verified(z):
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,n=line.split('  ',1);assert sha(z.read(n))==h
    with tempfile.TemporaryDirectory(prefix='89f13b-') as tmp:
        p=pathlib.Path(tmp);p.chmod(0o755);code=p/'code';code.mkdir()
        for name in ('parent89f12d.zip','parent89f12c.zip','parent89f12b.zip','parent89f12.zip','parent89f10.zip'):
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                verified(z)
                for dep in ('quarantine.py','recovery.py','anchor.py'):
                    if dep in z.namelist():(code/dep).write_bytes(z.read(dep))
                raw=z.read(name)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:verified(z);z.extractall(code)
        for name in ('protected.py','qualify.py'):shutil.copyfile(P/name,code/name)
        e=json.loads((code/'public_evidence.json').read_text());cfg=e['config'];a,b=e['issuers'];root=Ed25519PrivateKey.generate();cfg['root']=public_bytes(root.public_key()).hex();config=json.loads(a['certificates'][next(iter(a['certificates']))]['payload'])['config']
        def signed(x,domain):
            raw=canon(x);return dict(payload=raw.decode(),signature=root.sign(domain+raw).hex())
        e['controls']=[signed(dict(version=1,scope=cfg['scope'],config=config,sequence=1,previous=a['public'],action='rotate',new=b['public']),ADMIN),signed(dict(version=1,scope=cfg['scope'],config=config,sequence=2,issuer=b['public']),QUARANTINE)]
        (code/'public_evidence.json').write_text(json.dumps(e));del root
        for f in code.iterdir():f.chmod(0o444)
        code.chmod(0o555)
        for name,uid in [('receiver',RECEIVER),('witness',WITNESS)]:
            d=p/name;d.mkdir(mode=0o700);os.chown(d,uid,uid)
        l=p/'receiver/local.db';w=p/'witness/head.db';sock=p/'rpc.sock';provision(l,w,cfg)
        for f,uid in [(l,RECEIVER),(w,WITNESS)]:os.chown(f,uid,uid);f.chmod(0o600)
        genesis=p/'genesis';shutil.copyfile(l,genesis)
        def start_server():
            s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.bind(str(sock));os.chown(sock,0,RECEIVER);sock.chmod(0o660);s.listen(8)
            wrapper="import sys;sys.path.insert(0,sys.argv[1]);from qualify import ids;ids(int(sys.argv[2]));from protected import serve;import json,pathlib;serve(sys.argv[3],int(sys.argv[4]),json.loads((pathlib.Path(sys.argv[1])/'public_evidence.json').read_text())['config'])"
            proc=subprocess.Popen(drop(WITNESS,'-c',wrapper,code,WITNESS,w,s.fileno()),pass_fds=(s.fileno(),),cwd=p/'witness');s.close();return proc
        def stop(proc):proc.terminate();proc.wait(timeout=5);sock.unlink()
        def run(mode,expected=0):
            wrapper='import sys;sys.path.insert(0,sys.argv[1]);from qualify import role;role(sys.argv[2],sys.argv[3])'
            r=subprocess.run(drop(RECEIVER,'-c',wrapper,code,p,mode),capture_output=True,text=True,timeout=20)
            assert r.returncode==expected,(mode,r.stderr,r.stdout,r.returncode)
            if expected==0:results.append(json.loads(r.stdout))
        def state():
            with sqlite3.connect(w) as d:
                rev,h=d.execute('select revision,digest from head').fetchone();assert sha(canon(json.loads(d.execute('select image from mirror').fetchone()[0])))==h;pending=d.execute('select count(*) from pending').fetchone()[0];assert d.execute('pragma integrity_check').fetchone()==('ok',)
            with sqlite3.connect(l) as d:
                seq=d.execute('select seq from lifecycle').fetchone()[0];match=digest(d)==h;assert d.execute('pragma integrity_check').fetchone()==('ok',)
            return dict(revision=rev,pending=pending,sequence=seq,match=match)
        def custody():
            with sqlite3.connect(l) as d:return [d.execute('select * from '+t+' order by 1').fetchall() for t in ('probes','provenance')]
        proc=start_server()
        try:run('replay')
        finally:stop(proc)
        assert state()==dict(revision=13,pending=0,sequence=1,match=True);original=custody();assert len(original[1])==6
        oldl=p/'baseline-local';oldw=p/'baseline-witness';shutil.copyfile(l,oldl);shutil.copyfile(w,oldw)
        for point,expected in [('before-prepare',(13,0,1,True)),('after-prepare',(14,1,1,False)),('after-local',(14,1,2,True)),('after-ack',(14,0,2,True))]:
            shutil.copyfile(oldl,l);shutil.copyfile(oldw,w);proc=start_server()
            try:run('crash:'+point,23)
            finally:stop(proc)
            interrupted=state();assert tuple(interrupted.values())==expected,(point,interrupted)
            proc=start_server()
            try:
                if interrupted['pending']:
                    saved=p/'interrupted';shutil.copyfile(l,saved);shutil.copyfile(genesis,l);run('stale');shutil.copyfile(saved,l)
                run('recover');final=state();assert final==dict(revision=14,pending=0,sequence=2,match=True);assert custody()==original
                shutil.copyfile(l,p/'latest');shutil.copyfile(oldl,l);run('stale');shutil.copyfile(p/'latest',l);run('recover');assert custody()==original
            finally:stop(proc)
            faults.append(dict(point=point,interrupted=interrupted,final=final))
    result=dict(checks=sum(r['checks'] for r in results),decisions=40,observations=6,semantic_rejections=8,crash_cases=4,custody_preserved=True,eligible_cells_after=1,faults=faults,role_results=results,elapsed_seconds=time.perf_counter()-start)
    print(json.dumps(result,indent=2));(P/'results.json').write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main(sys.argv[1])
