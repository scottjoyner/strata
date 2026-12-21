"""Local Linux DAC qualification, root supervisor trusted; no fleet changes."""
import hashlib,json,os,pathlib,shutil,socket,sqlite3,subprocess,sys,tempfile,zipfile
P=pathlib.Path(__file__).resolve().parent
UIDS={'issuer':65531,'receiver':65532,'client':65533}
PIN='cf83023224bc9be60029888b4358ea64c53d6611a6501716469415f38653f42d'

def identity(uid):
    assert os.getuid()==os.geteuid()==os.getgid()==os.getegid()==uid and not os.getgroups()
    st=dict(line.split(':',1) for line in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in line)
    assert all(int(st[k].strip(),16)==0 for k in ('CapEff','CapPrm','CapBnd','CapAmb','CapInh'))
    assert st['NoNewPrivs'].strip()=='1'
    return uid

def dropped(role,*args):
    u=UIDS[role]
    return ['setpriv',f'--reuid={u}',f'--regid={u}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,'-I','-B',*map(str,args)]

def client(fd,base):
    base=pathlib.Path(base); checks=0; denied=[]
    def check(v):
        nonlocal checks
        assert v;checks+=1
    def blocked(name,fn):
        try:fn()
        except PermissionError:denied.append(name);check(True)
        else:raise AssertionError(name)
    check(identity(UIDS['client'])==UIDS['client'])
    db=base/'receiver'/'ledger.db'; code=base/'code'; private=base/'issuer'/'canary'; cfg=base/'config.json'
    # Receiver creates the database before returning initial status.
    with socket.socket(fileno=fd) as s,s.makefile('rwb') as f:
        def call(x):
            f.write(json.dumps(x,separators=(',',':')).encode()+b'\n');f.flush();return json.loads(f.readline())
        def ok(x,result=None):
            r=call(x);check(r['ok'] and (result is None or r['result']==result));return r['result']
        def reject(x):check(call(x)=={'ok':False,'error':'rejected'})
        e=json.loads((code/'public_evidence.json').read_text()); a,b=e['issuers']; controls=e['controls']; first=next(iter(a['certificates'])); x=json.loads(a['certificates'][first]['payload'])
        check(ok({'op':'status'})['active']==a['public'])
        blocked('read receiver database',lambda:db.read_bytes())
        blocked('open receiver database for write',lambda:os.open(db,os.O_WRONLY))
        blocked('unlink receiver database',db.unlink)
        blocked('create receiver journal',lambda:(db.parent/'ledger.db-journal').touch())
        blocked('list receiver private directory',lambda:list(db.parent.iterdir()))
        blocked('read issuer private canary',private.read_bytes)
        blocked('modify receiver code',lambda:os.open(code/'receiver.py',os.O_WRONLY))
        blocked('modify bootstrap config',lambda:os.open(cfg,os.O_WRONLY))
        blocked('replace bootstrap config',cfg.unlink)
        blocked('replace receiver directory',lambda:db.parent.rename(base/'renamed'))
        reject({'op':'observe','request':x['request'],'fresh':100,'reuse':1,'evidence':'0'*64})
        reject({'op':'accept',**a['certificates'][first]})
        with zipfile.ZipFile(code/'parent89f3.zip') as z:trials=json.loads(z.read('trials.json'))
        seen=0
        for i,t in enumerate(trials):
            expected=t['arms']['explore']; idx=str(i)
            req=hashlib.sha256(json.dumps(['phase89f7-reservation','9d8507dc2ba6155164743ba76f17ff99bedfef0df1127cd6703c0540b7cb63df',i],separators=(',',':')).encode()).hexdigest()
            ok(dict(op='decide',request=req,scale=t['scale'],hits=expected['hits']),expected['plan'])
            if idx in a['certificates']:
                if seen==3:ok(controls[0],'accepted');reject(controls[0])
                reject(dict(op='accept',**(b if seen<3 else a)['certificates'][idx]))
                cert=(a if seen<3 else b)['certificates'][idx];ok(dict(op='accept',**cert),'accepted');reject(dict(op='accept',**cert));seen+=1
            check(sum(ok({'op':'status'})['budget'].values())==expected['budget_spent'])
        ok(controls[1],'accepted');reject(dict(op='accept',**b['certificates'][first]));final=ok({'op':'status'});check(final['budget']=={'observed':6} and final['active'] is None and seen==6)
    print(json.dumps(dict(checks=checks,denied=denied,decisions=len(trials),observations=seen,final=final,uid=os.getuid())))

def main(parent):
    assert os.geteuid()==0 and sys.platform=='linux' and shutil.which('setpriv')
    parent=pathlib.Path(parent).resolve(); assert hashlib.sha256(parent.read_bytes()).hexdigest()==PIN
    with tempfile.TemporaryDirectory(prefix='phase89f11-') as tmp:
        base=pathlib.Path(tmp);base.chmod(0o755); code=base/'code';code.mkdir(mode=0o755)
        with zipfile.ZipFile(parent) as z:z.extractall(code)
        for line in (code/'SHA256SUMS').read_text().splitlines():
            h,n=line.split('  ',1);assert hashlib.sha256((code/n).read_bytes()).hexdigest()==h
        shutil.copyfile(__file__,code/'isolation.py')
        for p in code.iterdir():p.chmod(0o444)
        code.chmod(0o555)
        for role in ('issuer','receiver'):
            p=base/role;p.mkdir(mode=0o700);os.chown(p,UIDS[role],UIDS[role])
        canary=base/'issuer'/'canary';canary.write_text('nonsecret DAC test fixture');os.chown(canary,UIDS['issuer'],UIDS['issuer']);canary.chmod(0o600)
        e=json.loads((code/'public_evidence.json').read_text()); cfg=base/'config.json';cfg.write_text(json.dumps(e['config']));cfg.chmod(0o444)
        env={'PATH':os.environ['PATH'],'HOME':'/nonexistent','LANG':'C.UTF-8'}
        # Use -I, then explicitly import only the root-owned frozen code directory.
        wrapper="import sys,runpy;sys.path.insert(0,sys.argv[1]);from isolation import identity;identity(int(sys.argv[2]));sys.argv=sys.argv[3:];runpy.run_path(sys.argv[0],run_name='__main__')"
        def role_cmd(role,script,*args):return dropped(role,'-c',wrapper,code,UIDS[role],code/script,*args)
        # Fresh issuer verifies archive and signs under a separate UID. No key exported.
        issuer=subprocess.run(role_cmd('issuer','issuer.py',code/'parent89f3.zip'),cwd=base/'issuer',env=env,capture_output=True,text=True,check=True,timeout=20)
        issued=json.loads(issuer.stdout);assert len(issued['certificates'])==6 and issued['public']!=e['issuers'][0]['public']
        # Issuer cannot inspect receiver state either (private directory already exists).
        probe="import sys,pathlib;sys.path.insert(0,sys.argv[1]);from isolation import identity;identity(int(sys.argv[2]));\ntry:list(pathlib.Path(sys.argv[3]).iterdir())\nexcept PermissionError:print('denied')\nelse:raise AssertionError('issuer accessed receiver')"
        out=subprocess.check_output(dropped('issuer','-c',probe,code,UIDS['issuer'],base/'receiver'),env=env,text=True,timeout=5);assert out.strip()=='denied'
        left,right=socket.socketpair(); db=base/'receiver'/'ledger.db'
        receiver=subprocess.Popen(role_cmd('receiver','receiver.py',db,cfg),stdin=left,stdout=left,stderr=subprocess.PIPE,cwd=base/'receiver',env=env)
        left.close()
        try:
            cc="import sys;sys.path.insert(0,sys.argv[1]);from isolation import client;client(int(sys.argv[2]),sys.argv[3])"
            c=subprocess.run(dropped('client','-c',cc,code,right.fileno(),base),pass_fds=(right.fileno(),),env=env,capture_output=True,text=True,timeout=20,check=True)
        finally:
            right.close()
            try: _,err=receiver.communicate(timeout=5)
            except subprocess.TimeoutExpired:receiver.kill();_,err=receiver.communicate()
        assert receiver.returncode==0,err
        result=json.loads(c.stdout);assert result['final']==json.loads((code/'results.json').read_text())['final_state']
        with sqlite3.connect(db) as d:
            assert d.execute('pragma integrity_check').fetchone()==('ok',)
            assert d.execute('select count(*) from probes where state="observed"').fetchone()==(6,)
        assert db.stat().st_uid==UIDS['receiver']
        result.update(issuer_uid=UIDS['issuer'],receiver_uid=UIDS['receiver'],fresh_issuer_certificates=6,issuer_receiver_directory_denied=True,db_integrity='ok',archived_final_state_parity=True,parent_sha256=PIN)
        print(json.dumps(result,indent=2))
if __name__=='__main__':main(sys.argv[1])
