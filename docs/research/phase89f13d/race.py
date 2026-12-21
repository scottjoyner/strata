"""Controlled interprocess acceptance/quarantine ordering with inherited protected witness."""
import hashlib,io,json,os,pathlib,shutil,socket,sqlite3,subprocess,sys,tempfile,time,zipfile
P=pathlib.Path(__file__).resolve().parent
PIN='0af97920c17ead8b94e1c65bfae20e1bd4be0c82c76f24011f0af6160500a7ff'
R,W=65532,65530

def sha(b):return hashlib.sha256(b).hexdigest()
def verify(z):
    for line in z.read('SHA256SUMS').decode().splitlines():
        h,n=line.split('  ',1);assert sha(z.read(n))==h,n

def ids(uid):
    assert os.getuid()==os.geteuid()==os.getgid()==os.getegid()==uid and not os.getgroups()
    s=dict(l.split(':',1) for l in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in l)
    assert s['NoNewPrivs'].strip()=='1' and all(int(s[k],16)==0 for k in ('CapEff','CapPrm','CapBnd','CapAmb','CapInh'))

def drop(uid,*a):
    return ['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,'-I','-B',*map(str,a)]

def waitfile(p,proc=None):
    deadline=time.monotonic()+8
    while not p.exists():
        if proc is not None and proc.poll() is not None:raise RuntimeError(('early exit',proc.communicate()))
        if time.monotonic()>deadline:raise TimeoutError(str(p))
        time.sleep(.005)

def role(base,mode,op='',point='',crash=''):
    import protected as m
    from ingest import request_id
    from cryptography.exceptions import InvalidSignature
    ids(R);p=pathlib.Path(base);d=p/'receiver';l=d/'local.db';sock=p/'rpc.sock';code=p/'code';e=json.loads((code/'public_evidence.json').read_text());cfg=e['config'];a,b=e['issuers'];c=e['controls'];cert=b['certificates'][str(max(map(int,b['certificates'])))]
    def submit(g,op,cert):return g.call(op,cert['payload'].encode(),bytes.fromhex(cert['signature']))
    def head():return m.rpc(sock,{'op':'head'})
    if mode=='baseline':
        g=m.Gate(l,sock,cfg);seen=0;decisions=0
        with zipfile.ZipFile(code/'parent89f3.zip') as z:trials=json.loads(z.read('trials.json'))
        for i,t in enumerate(trials):
            x=t['arms']['explore'];assert g.call('decide',request_id(i),t['scale'],x['hits'])==x['plan'];decisions+=1
            if str(i) in a['certificates']:
                if seen==4:submit(g,'control',c[0])
                if seen==5:break
                submit(g,'accept',(a if seen<4 else b)['certificates'][str(i)]);seen+=1
            assert sum(g.call('status')['budget'].values())==x['budget_spent']
        assert seen==5 and head()['revision']==12 and g.call('status')['budget']=={'observed':5,'pending':1}
        print(json.dumps(dict(decisions=decisions,observations=seen,revision=12)));return
    if mode=='ack-test':
        rev=int(op);dig=point;before=head()
        for ar,ad in ((rev,'0'*64),(before['revision']+1,dig),(0,dig),(True,dig)):
            try:m.rpc(sock,dict(op='ack',revision=ar,digest=ad))
            except ValueError:pass
            else:raise AssertionError('invalid ACK accepted')
            assert head()==before
        expected=dict(revision=rev,digest=dig,pending=None)
        for _ in range(2):
            assert m.rpc(sock,dict(op='ack',revision=rev,digest=dig))==expected
            assert head()==before
        print(json.dumps(dict(invalid_rejected=4,historical_repeats=2)));return
    if mode=='second':
        original=m.connect
        def traced(path):
            conn=original(path)
            def trace(sql):
                if sql=='BEGIN IMMEDIATE':(d/'contender').touch()
            conn.set_trace_callback(trace);return conn
        m.connect=traced
    def hook(name):
        if mode=='first' and name==point:
            (d/'ready').touch();waitfile(d/'release')
            if crash=='crash':os._exit(23)
        if mode=='second' and name==point:
            (d/'ready2').touch();waitfile(d/'release2')
    try:
        g=m.Gate(l,sock,cfg,hook);submit(g,op,cert if op=='accept' else c[1]);result={'ok':True}
    except (ValueError,sqlite3.Error,OSError,InvalidSignature) as exc:result={'ok':False,'error':str(exc)}
    print(json.dumps(result))

def main(parent):
    assert os.geteuid()==0 and sys.platform=='linux' and shutil.which('setpriv')
    raw=pathlib.Path(parent).read_bytes();assert sha(raw)==PIN;start=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix='89f13c-') as td:
        p=pathlib.Path(td);p.chmod(0o755);code=p/'code';code.mkdir()
        for name in ('parent89f13.zip','parent89f12d.zip','parent89f12c.zip','parent89f12b.zip','parent89f12.zip','parent89f10.zip'):
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                verify(z)
                for dep in ('protected.py','quarantine.py','recovery.py','anchor.py'):
                    if dep in z.namelist():(code/dep).write_bytes(z.read(dep))
                raw=z.read(name)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:verify(z);z.extractall(code)
        shutil.copyfile(P/'protected.py',code/'protected.py');shutil.copyfile(__file__,code/'race.py');sys.path.insert(0,str(code))
        from protected import provision,digest,image
        from quarantine import Quarantine,QUARANTINE
        from anchor import args
        from lifecycle import ADMIN
        from certificates import public_bytes,Ed25519PrivateKey
        from ingest import canon
        e=json.loads((code/'public_evidence.json').read_text());cfg=e['config'];a,b=e['issuers'];root=Ed25519PrivateKey.generate();cfg['root']=public_bytes(root.public_key()).hex();config=json.loads(a['certificates'][next(iter(a['certificates']))]['payload'])['config']
        def signed(x,domain):
            raw=canon(x);return dict(payload=raw.decode(),signature=root.sign(domain+raw).hex())
        e['controls']=[signed(dict(version=1,scope=cfg['scope'],config=config,sequence=1,previous=a['public'],action='rotate',new=b['public']),ADMIN),signed(dict(version=1,scope=cfg['scope'],config=config,sequence=2,issuer=b['public']),QUARANTINE)]
        (code/'public_evidence.json').write_text(json.dumps(e));del root
        for f in code.iterdir():f.chmod(0o444)
        code.chmod(0o555)
        for name,uid in [('receiver',R),('witness',W)]:
            d=p/name;d.mkdir(mode=0o700);os.chown(d,uid,uid)
        d=p/'receiver';l=d/'local.db';w=p/'witness/head.db';sock=p/'rpc.sock';provision(l,w,cfg)
        for f,uid in [(l,R),(w,W)]:os.chown(f,uid,uid);f.chmod(0o600)
        def start_server():
            s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.bind(str(sock));os.chown(sock,0,R);sock.chmod(0o660);s.listen(8)
            wrapper="import sys;sys.path.insert(0,sys.argv[1]);from race import ids;ids(int(sys.argv[2]));from protected import serve;import json,pathlib;serve(sys.argv[3],int(sys.argv[4]),json.loads((pathlib.Path(sys.argv[1])/'public_evidence.json').read_text())['config'])"
            proc=subprocess.Popen(drop(W,'-c',wrapper,code,W,w,s.fileno()),pass_fds=(s.fileno(),),cwd=p/'witness');s.close();return proc
        def stop(proc):proc.terminate();proc.wait(timeout=5);sock.unlink()
        def launch(*a):
            wrapper='import sys;sys.path.insert(0,sys.argv[1]);from race import role;role(*sys.argv[2:])'
            return subprocess.Popen(drop(R,'-c',wrapper,code,p,*a),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        def finish(proc,expected=0):
            out,err=proc.communicate(timeout=15);assert proc.returncode==expected,(proc.returncode,out,err);return json.loads(out) if expected==0 else {'exit':expected}
        def state():
            with sqlite3.connect(w) as db:
                rev,h=db.execute('select revision,digest from head').fetchone();assert sha(canon(json.loads(db.execute('select image from mirror').fetchone()[0])))==h;assert db.execute('select count(*) from pending').fetchone()==(0,);assert db.execute('pragma integrity_check').fetchone()==('ok',)
            with sqlite3.connect(l) as db:assert digest(db)==h;assert db.execute('pragma integrity_check').fetchone()==('ok',)
            return rev,h
        server=start_server()
        try:baseline=finish(launch('baseline'))
        finally:stop(server)
        assert state()[0]==12;oldl=p/'baseline-local';oldw=p/'baseline-witness';shutil.copyfile(l,oldl);shutil.copyfile(w,oldw)
        # Build an independent sequential reference for each ordering using the same policy implementation.
        refs={};cert=b['certificates'][str(max(map(int,b['certificates'])))]
        for first in ('accept','quarantine'):
            ref=p/(first+'.db');shutil.copyfile(oldl,ref);g=Quarantine(ref,*args(cfg));ops=[first,'quarantine' if first=='accept' else 'accept']
            for op in ops:
                c=cert if op=='accept' else e['controls'][1]
                try:getattr(g,op)(c['payload'].encode(),bytes.fromhex(c['signature']))
                except ValueError:
                    assert first=='quarantine' and op=='accept'
            with sqlite3.connect(ref) as db:refs[first]=dict(digest=digest(db),audit=db.execute('select action from lifecycle_audit order by n').fetchall(),budget=g.status()['budget'],eligible=g.eligibility()['learned'],excluded=g.eligibility()['excluded'])
        results=[]
        cases=[(op,'before-prepare','normal') for op in ('accept','quarantine') for _ in range(3)]+[(op,'after-prepare','crash') for op in ('accept','quarantine')]+[('accept','after-local','normal'),('accept','after-local','newer-pending')]
        for first,point,crash in cases:
            second='quarantine' if first=='accept' else 'accept';shutil.copyfile(oldl,l);shutil.copyfile(oldw,w)
            for f in ('ready','release','contender','ready2','release2'):(d/f).unlink(missing_ok=True)
            server=start_server();procs=[]
            try:
                x=launch('first',first,point,crash);procs.append(x);waitfile(d/'ready',x)
                y=launch('second',second,'after-prepare' if crash=='newer-pending' else '');procs.append(y);waitfile(d/'contender',y)
                # The trace callback has entered BEGIN IMMEDIATE. For pre-commit
                # faults the first still owns the local write transaction.
                if point!='after-local':
                    time.sleep(.03);assert y.poll() is None
                    (d/'release').touch();xr=finish(x,23 if crash=='crash' else 0);yr=finish(y)
                elif crash=='newer-pending':
                    waitfile(d/'ready2',y)
                    with sqlite3.connect(w) as db:
                        assert db.execute('select revision from head').fetchone()==(14,)
                        assert db.execute('select count(*) from pending').fetchone()==(1,)
                    (d/'release').touch();xr=finish(x);assert xr=={'ok':True}
                    with sqlite3.connect(w) as db:
                        assert db.execute('select count(*) from pending').fetchone()==(1,)
                    (d/'release2').touch();yr=finish(y)
                else:
                    yr=finish(y);(d/'release').touch();xr=finish(x)
                rev,h=state();ref=refs[first];assert h==ref['digest'];assert rev==(14 if first=='accept' else 13)
                if first=='accept':assert yr['ok']
                else:assert yr=={'ok':False,'error':'no active issuer'}
                if crash=='normal' and point=='before-prepare':assert xr['ok'],xr
                if point=='after-local':assert xr=={'ok':True},xr
                results.append(dict(first=first,point=point,mode=crash,first_reply=xr,second_reply=yr,revision=rev,pending=0,budget=ref['budget'],eligible=ref['eligible'],excluded=ref['excluded'],exact_sequential_state=True))
            finally:
                for proc in procs:
                    if proc.poll() is None:proc.kill();proc.communicate()
                stop(server)
        # Restart the witness and verify historical ACKs do not advance or alter its state.
        before=state()
        with sqlite3.connect(w) as db:
            receipts=db.execute('select revision,digest from acknowledged order by revision').fetchall()
            assert [r[0] for r in receipts]==list(range(1,15))
        server=start_server()
        try:ack_controls=finish(launch('ack-test',str(receipts[-2][0]),receipts[-2][1]))
        finally:stop(server)
        assert state()==before
        out=dict(ack_controls=ack_controls,ack_history_count=len(receipts),baseline=baseline,cases=len(results),ordered_contentions=6,crash_contentions=2,delayed_ack_cases=2,exact_state_matches=len(results),results=results,elapsed_seconds=time.perf_counter()-start)
        print(json.dumps(out,indent=2))
if __name__=='__main__':main(sys.argv[1])
